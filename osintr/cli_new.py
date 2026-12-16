"""Nuovi sottocomandi CLI per i moduli GeoSintr (Fase 1).

``python -m osintr geo ...`` / ``satellite ...`` / ``radio ...`` /
``movement ...`` / ``timeline ...`` / ``dataset ...`` / ``threat ...`` /
``social ...`` / ``media ...`` / ``graph ...`` / ``workflow ...``

Stile seguito: quello di ``osintr.cli`` (argparse, validazione input,
errori puliti su stderr con codice di uscita non-zero, output
strutturato JSON di default). Nessuna chiamata di rete: tutti i
comandi lavorano solo su argomenti e file JSON locali forniti
dall'utente.

Codici di uscita: 0 ok, 2 input non valido / autorizzazione mancante,
4 file non leggibile o non scrivibile.

Gate di autorizzazione: ``radio triangulate`` e ``movement reconstruct``
rifiutano il comando se manca anche uno solo tra ``--authorized``,
``--case-ref`` e ``--provenance`` (stesso gate della libreria:
``osintr.analysis.audit.require_authorization``). La stima prodotta
è una stima di zona con incertezza, mai una posizione esatta.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from typing import Any, Callable, Mapping, Sequence

from .cli_parser import ItalianArgumentParser

NEW_COMMANDS = (
    "geo",
    "satellite",
    "radio",
    "movement",
    "timeline",
    "dataset",
    "threat",
    "social",
    "media",
    "graph",
    "workflow",
    "case",
    "watch",
    "export",
    "crypto-labels",
    "plugins",
    "registries",
    "risk-datasets",
    "doctor-live",
    "forge",
    "identity",
    "backup",
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _err(message: str) -> int:
    print(f"[!] {message}", file=sys.stderr)
    return 2


def _file_err(message: str) -> int:
    print(f"[!] {message}", file=sys.stderr)
    return 4


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def _emit(data: Any) -> None:
    print(json.dumps(_jsonable(data), indent=2, ensure_ascii=False, default=str))


def _write_output(path: str | None, text: str) -> int | None:
    """Scrive ``text`` in ``path`` (se dato) e restituisce il codice errore."""
    if path is None:
        print(text)
        return None
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        return _file_err(f"impossibile scrivere {path}: {exc}")
    print(f"Salvato in: {path}")
    return None


def _load_json(path: str) -> Any:
    """Legge un file JSON locale; solleva OSError / ValueError."""
    if not os.path.exists(path):
        raise OSError(f"file non trovato: {path}")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _load_json_arg(path: str) -> tuple[Any | None, int | None]:
    try:
        return _load_json(path), None
    except OSError as exc:
        return None, _file_err(str(exc))
    except ValueError as exc:
        return None, _err(f"JSON non valido in {path}: {exc}")


def _load_list(path: str, what: str = "record") -> tuple[list[Any] | None, int | None]:
    data, code = _load_json_arg(path)
    if code is not None:
        return None, code
    if not isinstance(data, list) or not data:
        return None, _err(f"{path}: serve una lista JSON non vuota di {what}")
    return data, None


def _coord(text: str):
    """Parsa 'lat,lon' (decimali o DMS) con validazione dei range."""
    from .geospatial.coordinates import parse_coordinate

    return parse_coordinate(text)


def _points_from_file(path: str) -> tuple[list[Any] | None, int | None]:
    """Punti da file JSON: lista di dict {lat,lon}/{latitude,longitude},
    lista di coppie [lat, lon], o FeatureCollection GeoJSON."""
    from .geospatial.coordinates import Coordinate
    from .geospatial.geojson import extract_points

    data, code = _load_json_arg(path)
    if code is not None:
        return None, code
    try:
        if isinstance(data, Mapping) and str(data.get("type")) in (
            "FeatureCollection",
            "Feature",
        ):
            points = extract_points(data)  # type: ignore[arg-type]
            return points, None
        if not isinstance(data, list):
            return None, _err(f"{path}: atteso un elenco di punti o un GeoJSON")
        points = []
        for item in data:
            if isinstance(item, Mapping):
                lat = item.get("latitude", item.get("lat"))
                lon = item.get("longitude", item.get("lon"))
                if lat is None or lon is None:
                    return None, _err(
                        f"{path}: punto senza lat/lon: {item!r}"
                    )
                points.append(Coordinate(float(lat), float(lon)))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                points.append(Coordinate(float(item[0]), float(item[1])))
            else:
                return None, _err(f"{path}: punto non riconosciuto: {item!r}")
        if not points:
            return None, _err(f"{path}: nessun punto trovato")
        return points, None
    except (TypeError, ValueError) as exc:
        return None, _err(f"{path}: coordinate non valide: {exc}")


def _raster_from_file(path: str, key: str) -> tuple[Any | None, int | None]:
    data, code = _load_json_arg(path)
    if code is not None:
        return None, code
    if not isinstance(data, Mapping) or key not in data:
        return None, _err(f"{path}: atteso un oggetto JSON con chiave {key!r}")
    raster = data[key]
    if (
        not isinstance(raster, list)
        or not raster
        or not all(isinstance(row, list) and row for row in raster)
    ):
        return None, _err(f"{path}: {key!r} deve essere una matrice non vuota")
    try:
        return [[float(v) for v in row] for row in raster], None
    except (TypeError, ValueError):
        return None, _err(f"{path}: {key!r} deve contenere solo numeri")


def _auth_gate(args: Any) -> int | None:
    """Gate obbligatorio per triangolazione e movimenti. Ritorna il codice
    di errore (2) se manca qualcosa, altrimenti None."""
    missing = []
    if not getattr(args, "authorized", False):
        missing.append("--authorized")
    if not getattr(args, "case_ref", None):
        missing.append("--case-ref")
    if not getattr(args, "provenance", None):
        missing.append("--provenance")
    if missing:
        print(
            "[!] operazione rifiutata: servono "
            + ", ".join(missing)
            + " (autorizzazione esplicita, riferimento al caso e "
            "provenienza documentata dei dati)",
            file=sys.stderr,
        )
        return 2
    return None


def _add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="OBBLIGATORIO: conferma che i dati sono in possesso legittimo "
        "(consenso, ordine dell'autorità, caso forense autorizzato, "
        "dispositivo proprio)",
    )
    parser.add_argument("--case-ref", help="OBBLIGATORIO: riferimento al caso")
    parser.add_argument(
        "--provenance",
        help="OBBLIGATORIO: provenienza documentata dei dati",
    )
    parser.add_argument("--actor", default="", help="analista/operatore")


def _add_output_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="scrive l'output in FILE invece di stamparlo",
    )


def _run(fn: Callable[[Any], int], args: Any) -> int:
    """Esegue un handler convertendo gli errori di validazione in codici
    di uscita puliti, senza traceback."""
    try:
        return fn(args)
    except ValueError as exc:
        return _err(str(exc))
    except OSError as exc:
        return _file_err(str(exc))


# ---------------------------------------------------------------------------
# geo
# ---------------------------------------------------------------------------


def cmd_geo_parse(args: Any) -> int:
    coord = _coord(args.coordinate)
    _emit({"latitude": coord.latitude, "longitude": coord.longitude})
    return 0


def cmd_geo_distance(args: Any) -> int:
    from .geospatial.coordinates import haversine_km

    a, b = _coord(args.from_coord), _coord(args.to_coord)
    _emit(
        {
            "from": a.to_dict(),
            "to": b.to_dict(),
            "distance_km": round(haversine_km(a, b), 3),
        }
    )
    return 0


def cmd_geo_bearing(args: Any) -> int:
    from .geospatial.coordinates import bearing_degrees, haversine_km

    a, b = _coord(args.from_coord), _coord(args.to_coord)
    _emit(
        {
            "from": a.to_dict(),
            "to": b.to_dict(),
            "bearing_degrees": round(bearing_degrees(a, b), 2),
            "distance_km": round(haversine_km(a, b), 3),
        }
    )
    return 0


def cmd_geo_geohash(args: Any) -> int:
    from .geospatial.coordinates import decode_geohash, encode_geohash

    if args.decode:
        coord = decode_geohash(args.decode)
        _emit({"geohash": args.decode, **coord.to_dict()})
    else:
        if args.coordinate is None:
            return _err("serve --coordinate per codificare o --decode per decodificare")
        if not 1 <= args.precision <= 12:
            return _err("--precision deve essere tra 1 e 12")
        _emit(
            {
                "coordinate": _coord(args.coordinate).to_dict(),
                "geohash": encode_geohash(_coord(args.coordinate), args.precision),
                "precision": args.precision,
            }
        )
    return 0


def cmd_geo_bbox(args: Any) -> int:
    from .geospatial.coordinates import bounding_box, bounding_box_around

    if args.center is not None:
        if args.radius_km is None or args.radius_km <= 0:
            return _err("--radius-km deve essere positivo con --center")
        box = bounding_box_around(_coord(args.center), args.radius_km)
    else:
        if args.points is None:
            return _err("serve --points FILE oppure --center con --radius-km")
        points, code = _points_from_file(args.points)
        if code is not None:
            return code
        box = bounding_box(points)  # type: ignore[arg-type]
    _emit(box.to_dict() if hasattr(box, "to_dict") else _jsonable(box))
    return 0


def cmd_geo_geojson(args: Any) -> int:
    from .geospatial.geojson import (
        bounding_box_geojson,
        count_features,
        extract_points,
        validate_geojson,
    )

    data, code = _load_json_arg(args.file)
    if code is not None:
        return code
    result = validate_geojson(data)
    result["feature_counts"] = count_features(data)  # type: ignore[arg-type]
    points = extract_points(data)  # type: ignore[arg-type]
    result["point_count"] = len(points)
    box = bounding_box_geojson(data)  # type: ignore[arg-type]
    result["bounding_box"] = box.to_dict() if hasattr(box, "to_dict") else _jsonable(box)
    _emit(result)
    return 0


def cmd_geo_density(args: Any) -> int:
    from .geospatial.density import count_per_cell, detect_spatial_outliers

    if args.cell_size <= 0:
        return _err("--cell-size deve essere positivo")
    points, code = _points_from_file(args.points)
    if code is not None:
        return code
    result = count_per_cell(points, args.cell_size)  # type: ignore[arg-type]
    data: dict[str, Any] = {
        "cell_size_deg": result.cell_size_deg,
        "total_points": result.total_points,
        "cells": [
            {"cell": _jsonable(c.cell), "count": c.count} for c in result.cells
        ],
        "mean_density": result.mean_density,
        "median_density": result.median_density,
    }
    if args.outliers:
        data["outliers"] = [
            _jsonable(o)
            for o in detect_spatial_outliers(points, args.cell_size)  # type: ignore[arg-type]
        ]
    _emit(data)
    return 0


def cmd_geo_map(args: Any) -> int:
    from .geospatial.coordinates import Coordinate
    from .geospatial.maps import MapPoint, export_html_map, render_svg_map

    points, code = _points_from_file(args.points)
    if code is not None:
        return code
    labels = list(args.label or [])
    map_points = [
        MapPoint(
            point,
            label=labels[i] if i < len(labels) else "",
        )
        for i, point in enumerate(points)  # type: ignore[arg-type]
    ]
    if args.format == "html":
        text = export_html_map(map_points, title=args.title)
    else:
        text = render_svg_map(map_points, title=args.title)
    code = _write_output(args.output, text)
    return code if code is not None else 0


def cmd_geo_overpass(args: Any) -> int:
    from .sources.geoint import OverpassSource

    try:
        lat, lon = (float(part) for part in args.coordinate.split(","))
    except ValueError:
        return _err("--coordinate: attese 'lat,lon' decimali")
    tags = tuple(
        tag.strip() for tag in (args.poi or "amenity,shop,tourism,leisure").split(",") if tag.strip()
    )
    result = OverpassSource(_http_client()).pois(
        lat, lon, radius_m=args.radius_m, tags=tags
    )
    if not result.ok or result.data is None:
        return _err(result.status.error or "Overpass non disponibile")
    _emit(result.data)
    return 0


def cmd_geo_mapillary(args: Any) -> int:
    from .sources.geoint import MapillaryConfig, MapillarySource

    try:
        lat, lon = (float(part) for part in args.coordinate.split(","))
    except ValueError:
        return _err("--coordinate: attese 'lat,lon' decimali")
    result = MapillarySource(
        _http_client(),
        MapillaryConfig(api_key=_api_key("MAPILLARY_API_KEY")),
    ).images(lat, lon, radius_m=args.radius_m)
    if result.status.status == "skipped":
        return _err(result.status.reason or "Mapillary disabilitato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "Mapillary non disponibile")
    _emit(result.data)
    return 0


# ---------------------------------------------------------------------------
# satellite
# ---------------------------------------------------------------------------


def cmd_sat_stats(args: Any) -> int:
    from .satellite.images import raster_stats

    raster, code = _raster_from_file(args.file, "raster")
    if code is not None:
        return code
    _emit(raster_stats(raster))  # type: ignore[arg-type]
    return 0


def cmd_sat_ndvi(args: Any) -> int:
    from .satellite.images import analyze_vegetation, compute_ndvi

    nir, code = _raster_from_file(args.file, "nir")
    if code is not None:
        return code
    red, code = _raster_from_file(args.file, "red")
    if code is not None:
        return code
    ndvi = compute_ndvi(nir, red)  # type: ignore[arg-type]
    result = {"ndvi": ndvi, "vegetation": analyze_vegetation(nir, red)}  # type: ignore[arg-type]
    _emit(result)
    return 0


def cmd_sat_change(args: Any) -> int:
    from .satellite.images import detect_change

    if not 0 <= args.threshold <= 1:
        return _err("--threshold deve essere tra 0 e 1")
    before, code = _raster_from_file(args.file, "before")
    if code is not None:
        return code
    after, code = _raster_from_file(args.file, "after")
    if code is not None:
        return code
    result = detect_change(before, after, threshold=args.threshold)  # type: ignore[arg-type]
    data = _jsonable(result)
    data["changed_mask"] = "omessa nell'output (matrice intera disponibile via libreria)"
    _emit(data)
    return 0


def cmd_sat_quality(args: Any) -> int:
    from .satellite.images import analyze_image_quality

    raster, code = _raster_from_file(args.file, "raster")
    if code is not None:
        return code
    metadata = None
    if args.metadata:
        metadata, code = _load_json_arg(args.metadata)
        if code is not None:
            return code
        if not isinstance(metadata, Mapping):
            return _err("--metadata: atteso un oggetto JSON")
    _emit(analyze_image_quality(raster, metadata))  # type: ignore[arg-type]
    return 0


def cmd_sat_report(args: Any) -> int:
    from .satellite.reports import (
        generate_satellite_report,
        report_to_markdown,
        validate_report,
    )

    images = None
    if args.images:
        images, code = _load_list(args.images, "immagine satellitare")
        if code is not None:
            return code
    report = generate_satellite_report(
        title=args.title,
        area=args.area,
        images=images,  # type: ignore[arg-type]
        findings=list(args.finding or []),
    )
    problems = validate_report(report)
    if args.format == "markdown":
        code = _write_output(args.output, report_to_markdown(report))
        return code if code is not None else 0
    data = report.to_dict()
    data["validation_problems"] = problems
    _emit(data)
    return 0


def cmd_sat_stac_search(args: Any) -> int:
    from .satellite.stac import search_scenes
    from .sources.http_client import HttpClientAdapter

    try:
        bbox = [float(part) for part in args.bbox.split(",")]
    except ValueError:
        return _err("--bbox: attese 4 coordinate separate da virgola (minlon,minlat,maxlon,maxlat)")
    if len(bbox) != 4:
        return _err("--bbox: attese 4 coordinate separate da virgola (minlon,minlat,maxlon,maxlat)")
    result = search_scenes(
        bbox=bbox,
        start_date=args.start,
        end_date=args.end,
        http=HttpClientAdapter(delay=1.0),
        max_cloud_cover=args.max_cloud,
        limit=args.limit,
    )
    if not result.ok or result.data is None:
        return _err(result.status.error or "catalogo STAC non disponibile")
    _emit(result.data.to_dict())
    return 0


def cmd_sat_download(args: Any) -> int:
    """Scarica un raster Sentinel-2 per area e date (Copernicus + STAC).

    1. Ricerca Copernicus (senza chiave) e salva i metadati del prodotto
       migliore in <out>/copernicus_products.json.
    2. Con --full: scarica il prodotto completo (ZIP) — richiede le
       credenziali gratuite CDSE (env COPERNICUS_USERNAME/PASSWORD).
    3. Senza --full: cerca la scena STAC meno nuvolosa e ritaglia la
       banda richiesta sulla bbox (rasterio/GDAL: senza rasterio avviso
       in italiano e solo metadati).
    """
    import json as _json
    import os as _os

    from .satellite.copernicus import (
        RASTERIO_HELP,
        CopernicusSource,
        raster_crop,
    )
    from .satellite.stac import search_scenes
    from .sources.http_client import HttpClientAdapter

    try:
        bbox = [float(part) for part in args.bbox.split(",")]
    except ValueError:
        return _err("--bbox: attese 4 coordinate separate da virgola (minlon,minlat,maxlon,maxlat)")
    if len(bbox) != 4:
        return _err("--bbox: attese 4 coordinate separate da virgola (minlon,minlat,maxlon,maxlat)")
    out_dir = args.out
    try:
        _os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        return _file_err(str(exc))
    http = HttpClientAdapter(delay=1.0)
    copernicus = CopernicusSource(http)
    search = copernicus.search_products(tuple(bbox), args.start, args.end, limit=5)
    if not search.ok or search.data is None:
        return _err(search.status.error or "catalogo Copernicus non disponibile")
    products = search.data.get("products") or []
    meta_path = _os.path.join(out_dir, "copernicus_products.json")
    with open(meta_path, "w", encoding="utf-8") as handle:
        _json.dump(search.data, handle, indent=2, ensure_ascii=False)
    summary: dict[str, Any] = {
        "copernicus_metadata": meta_path,
        "copernicus_products": len(products),
    }
    if args.full:
        if not products:
            return _err("nessun prodotto Copernicus trovato per area e date")
        best = min(
            products,
            key=lambda p: (
                p.get("cloud_cover_pct") is None,
                p.get("cloud_cover_pct") or 999.0,
            ),
        )
        token, token_error = copernicus.get_access_token()
        if token is None:
            print(f"[!] {token_error}", file=sys.stderr)
            summary["download"] = "saltato (credenziali CDSE mancanti)"
            _emit(summary)
            return 0
        zip_path = _os.path.join(out_dir, f"{best.get('name') or best.get('id')}.zip")
        downloaded = copernicus.download_product(str(best.get("id")), zip_path, token)
        if not downloaded.ok or downloaded.data is None:
            return _err(downloaded.status.error or "download Copernicus fallito")
        summary["download"] = downloaded.data
        _emit(summary)
        return 0
    # Percorso raster: scena STAC meno nuvolosa + ritaglio banda.
    stac = search_scenes(
        bbox=bbox,
        start_date=args.start,
        end_date=args.end,
        http=http,
        max_cloud_cover=args.max_cloud,
        limit=5,
    )
    if not stac.ok or stac.data is None or not stac.data.scenes:
        summary["raster"] = "nessuna scena STAC trovata (solo metadati Copernicus)"
        _emit(summary)
        return 0
    scene = min(
        stac.data.scenes,
        key=lambda s: (s.cloud_cover_pct is None, s.cloud_cover_pct or 999.0),
    )
    band = args.band
    cog_url = scene.data_links.get(band)
    if cog_url is None:
        available = sorted(scene.data_links)
        return _err(
            f"banda {band} non disponibile per la scena {scene.scene_id}; "
            f"bande disponibili: {', '.join(available) or 'nessuna'}"
        )
    out_path = _os.path.join(
        out_dir, f"{scene.scene_id}_{band}.tif".replace("/", "_")
    )
    cropped = raster_crop(cog_url, tuple(bbox), out_path)
    if not cropped.get("ok"):
        print(f"[!] {cropped.get('reason') or RASTERIO_HELP}", file=sys.stderr)
        summary["raster"] = "saltato (solo metadati)"
        _emit(summary)
        return 0
    summary["scene"] = scene.scene_id
    summary["raster"] = {"path": cropped.get("path"), "stats": cropped.get("stats")}
    _emit(summary)
    return 0


# ---------------------------------------------------------------------------
# radio
# ---------------------------------------------------------------------------


def _cell_record(args: Any):
    from .radio.cell import CellRecord

    return CellRecord(
        mcc=args.mcc,
        mnc=args.mnc,
        cid=args.cid,
        lac=args.lac,
        tac=args.tac,
        latitude=args.lat,
        longitude=args.lon,
        radio=args.radio or "",
        source=args.source or "",
    )


def cmd_radio_cell(args: Any) -> int:
    from .radio.cell import lookup_operator, validate_cell_record

    record = _cell_record(args)
    validation = validate_cell_record(record)
    country, operator = lookup_operator(args.mcc, args.mnc)
    _emit(
        {
            "record": _jsonable(record),
            "valid": validation.valid,
            "errors": validation.errors,
            "country": country,
            "operator": operator,
        }
    )
    return 0 if validation.valid else 2


def _load_cells(path: str):
    from .radio.cell import CellRecord

    data, code = _load_list(path, "cella radio")
    if code is not None:
        return None, code
    try:
        records = []
        for item in data:  # type: ignore[union-attr]
            if not isinstance(item, Mapping):
                return None, _err(f"{path}: ogni cella deve essere un oggetto JSON")
            records.append(CellRecord(**{k: v for k, v in item.items()}))
        return records, None
    except (TypeError, ValueError) as exc:
        return None, _err(f"{path}: record cella non valido: {exc}")


def cmd_radio_coverage(args: Any) -> int:
    from .radio.cell import analyze_coverage, score_data_quality

    records, code = _load_cells(args.file)
    if code is not None:
        return code
    stats = analyze_coverage(records)  # type: ignore[arg-type]
    data = _jsonable(stats)
    data["quality"] = _jsonable(score_data_quality(records))  # type: ignore[arg-type]
    _emit(data)
    return 0


def cmd_radio_geojson(args: Any) -> int:
    from .radio.cell import render_geojson

    records, code = _load_cells(args.file)
    if code is not None:
        return code
    geojson = render_geojson(records, skip_invalid=args.skip_invalid)  # type: ignore[arg-type]
    text = json.dumps(geojson, indent=2, ensure_ascii=False)
    code = _write_output(args.output, text)
    return code if code is not None else 0


def cmd_radio_wifi(args: Any) -> int:
    from .radio.wifi import WifiRecord, analyze_wifi_dataset, security_summary

    data, code = _load_list(args.file, "rete Wi-Fi")
    if code is not None:
        return code
    try:
        records = [WifiRecord(**item) for item in data if isinstance(item, Mapping)]  # type: ignore[union-attr]
    except (TypeError, ValueError) as exc:
        return _err(f"{args.file}: record Wi-Fi non valido: {exc}")
    if len(records) != len(data):  # type: ignore[arg-type]
        return _err(f"{args.file}: ogni rete Wi-Fi deve essere un oggetto JSON")
    result = {
        "analysis": _jsonable(analyze_wifi_dataset(records)),
        "security": security_summary(records),
    }
    _emit(result)
    return 0


def _parse_tower(spec: str):
    """'mcc,mnc,cid,lat,lon[,rssi][,ta]' -> TowerObservation."""
    from .radio.triangulation import TowerObservation

    parts = [p.strip() for p in spec.split(",")]
    if len(parts) < 5 or len(parts) > 7:
        raise ValueError(
            f"torre non valida {spec!r}: atteso mcc,mnc,cid,lat,lon[,rssi][,ta]"
        )
    try:
        mcc, mnc, cid = int(parts[0]), int(parts[1]), int(parts[2])
        lat, lon = float(parts[3]), float(parts[4])
        rssi = float(parts[5]) if len(parts) > 5 and parts[5] else None
        ta = int(parts[6]) if len(parts) > 6 and parts[6] else None
    except ValueError:
        raise ValueError(f"torre non valida {spec!r}: valori numerici attesi") from None
    return TowerObservation(
        mcc=mcc, mnc=mnc, cid=cid, latitude=lat, longitude=lon,
        rssi_dbm=rssi, timing_advance=ta, source="cli",
    )


def cmd_radio_triangulate(args: Any) -> int:
    from .radio.triangulation import estimate_position

    gate = _auth_gate(args)
    if gate is not None:
        return gate
    if not args.tower:
        return _err("serve almeno una --tower mcc,mnc,cid,lat,lon[,rssi][,ta]")
    try:
        observations = [_parse_tower(spec) for spec in args.tower]
    except ValueError as exc:
        return _err(str(exc))
    estimate = estimate_position(
        observations,
        authorized=True,
        case_ref=args.case_ref,
        provenance=args.provenance,
        actor=args.actor,
    )
    data = _jsonable(estimate)
    data["case_ref"] = args.case_ref
    data["provenance"] = args.provenance
    data["note"] = (
        "Stima di zona con incertezza, non posizione esatta: i database "
        "di antenne non forniscono la posizione reale di un telefono."
    )
    _emit(data)
    return 0


# ---------------------------------------------------------------------------
# movement
# ---------------------------------------------------------------------------


def _load_geotag_items(path: str) -> tuple[list[Any] | None, int | None]:
    """Geotag da file JSON (lista) o CSV (colonne city/timestamp/...)."""
    import csv

    if path.lower().endswith(".csv"):
        try:
            with open(path, encoding="utf-8", newline="") as handle:
                rows = [dict(row) for row in csv.DictReader(handle)]
        except OSError as exc:
            return None, _file_err(str(exc))
        except csv.Error as exc:
            return None, _err(f"CSV non valido in {path}: {exc}")
        if not rows:
            return None, _err(f"{path}: serve almeno un geotag")
        return rows, None
    return _load_list(path, "geotag")


def cmd_movement_from_geotags(args: Any) -> int:
    from .geospatial.geotags import geotags_to_records, nominatim_geocoder

    items, code = _load_geotag_items(args.file)
    if code is not None:
        return code
    geocoder = None
    if args.geocoder == "nominatim":
        from .sources.http_client import HttpClientAdapter

        # Rete usata solo su richiesta esplicita (--geocoder nominatim).
        geocoder = nominatim_geocoder(HttpClientAdapter(delay=1.0))
    weather_http = None
    if getattr(args, "weather", False):
        from .sources.http_client import HttpClientAdapter

        # Rete usata solo su richiesta esplicita (--weather).
        weather_http = HttpClientAdapter(delay=1.0)
    try:
        records, report = geotags_to_records(  # type: ignore[arg-type]
            items, geocoder=geocoder, weather_http=weather_http
        )
    except ValueError as exc:
        return _err(str(exc))
    payload = json.dumps(
        [record.to_dict() for record in records],
        indent=2,
        ensure_ascii=False,
    )
    # Scrittura diretta (senza la riga "Salvato in:" su stdout): lo stdout
    # del comando deve restare un unico JSON parsabile, che già riporta
    # il percorso del file in "output".
    try:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(payload)
    except OSError as exc:
        return _file_err(f"impossibile scrivere {args.output}: {exc}")
    summary = {
        "converted": report["converted"],
        "output": args.output,
        "crosscheck_findings": report["crosscheck_findings"],
        "records": report["records"],
        "note": (
            "Geotag = evidenza debole: coordinate del centro città con "
            "accuracy_m pari al raggio della città; usare solo con "
            "'movement reconstruct' (autorizzazione obbligatoria)."
        ),
    }
    _emit(summary)
    return 0


def cmd_movement_crosscheck(args: Any) -> int:
    from .geospatial.crosscheck import crosscheck_events

    data, code = _load_list(args.file, "evento con geotag")
    if code is not None:
        return code
    try:
        report = crosscheck_events(data)  # type: ignore[arg-type]
    except ValueError as exc:
        return _err(str(exc))
    _emit(
        {
            "events": len(report),
            "total_findings": sum(item["finding_count"] for item in report),
            "report": report,
            "note": (
                "I finding sono indizi di incoerenza, mai prove: un fuso "
                "o una lingua diversi non dimostrano che il geotag sia falso."
            ),
        }
    )
    return 0


def cmd_movement_reconstruct(args: Any) -> int:
    from .geospatial.movement import records_from_dicts, reconstruct_movement

    gate = _auth_gate(args)
    if gate is not None:
        return gate
    data, code = _load_list(args.file, "record di posizione")
    if code is not None:
        return code
    try:
        records = records_from_dicts(data)  # type: ignore[arg-type]
    except ValueError as exc:
        return _err(str(exc))
    if args.max_speed_kmh is not None and args.max_speed_kmh <= 0:
        return _err("--max-speed-kmh deve essere positiva")
    summary = reconstruct_movement(
        records,
        authorized=True,
        case_ref=args.case_ref,
        provenance=args.provenance,
        actor=args.actor,
        max_speed_kmh=args.max_speed_kmh or 300.0,
    )
    result = _jsonable(summary)
    result["case_ref"] = args.case_ref
    result["provenance"] = args.provenance
    _emit(result)
    return 0


# ---------------------------------------------------------------------------
# timeline
# ---------------------------------------------------------------------------


def _load_events(args: Any):
    from .timeline.engine import TimelineEngine, parse_event

    data, code = _load_list(args.file, "evento")
    if code is not None:
        return None, code
    try:
        events = [parse_event(item) for item in data if isinstance(item, Mapping)]  # type: ignore[union-attr]
    except ValueError as exc:
        return None, _err(str(exc))
    if len(events) != len(data):  # type: ignore[arg-type]
        return None, _err(f"{args.file}: ogni evento deve essere un oggetto JSON")
    return TimelineEngine(events), None


def cmd_timeline_build(args: Any) -> int:
    from .timeline.engine import (
        export_timeline_csv,
        export_timeline_json,
        export_timeline_markdown,
        visualize_timeline_html,
        visualize_timeline_text,
    )

    engine, code = _load_events(args)
    if code is not None:
        return code
    if args.window_seconds < 0:
        return _err("--window-seconds non può essere negativo")
    events = engine.build(deduplicate=args.dedup, window_seconds=args.window_seconds)  # type: ignore[union-attr]
    if args.format == "csv":
        text = export_timeline_csv(events)
    elif args.format == "markdown":
        text = export_timeline_markdown(events)
    elif args.format == "html":
        text = visualize_timeline_html(events, title=args.title or "Timeline")
    elif args.format == "text":
        text = visualize_timeline_text(events)
    else:
        text = export_timeline_json(events)
    code = _write_output(args.output, text)
    return code if code is not None else 0


def cmd_timeline_conflicts(args: Any) -> int:
    from .timeline.engine import analyze_temporal_conflicts

    engine, code = _load_events(args)
    if code is not None:
        return code
    events = engine.sorted_events()  # type: ignore[union-attr]
    _emit({"event_count": len(events), "conflicts": analyze_temporal_conflicts(events)})
    return 0


def cmd_timeline_intervals(args: Any) -> int:
    from .timeline.engine import analyze_intervals, validate_temporal_data

    engine, code = _load_events(args)
    if code is not None:
        return code
    events = engine.sorted_events()  # type: ignore[union-attr]
    _emit(
        {
            "intervals": analyze_intervals(events),
            "validation": validate_temporal_data(events),
        }
    )
    return 0


# ---------------------------------------------------------------------------
# dataset
# ---------------------------------------------------------------------------


def _load_records(path: str):
    data, code = _load_list(path, "record")
    if code is not None:
        return None, code
    if any(not isinstance(item, Mapping) for item in data):  # type: ignore[union-attr]
        return None, _err(f"{path}: ogni record deve essere un oggetto JSON")
    return data, None


def cmd_dataset_validate(args: Any) -> int:
    from .dataset.processing import validate_schema

    records, code = _load_records(args.file)
    if code is not None:
        return code
    schema, code = _load_json_arg(args.schema)
    if code is not None:
        return code
    if not isinstance(schema, Mapping):
        return _err("--schema: atteso un oggetto JSON")
    result = validate_schema(records, schema)  # type: ignore[arg-type]
    _emit(result)
    return 0 if result.get("valid") else 2


def cmd_dataset_stats(args: Any) -> int:
    from .dataset.processing import dataset_statistics

    records, code = _load_records(args.file)
    if code is not None:
        return code
    fields = [f.strip() for f in args.fields.split(",") if f.strip()] or None
    _emit(dataset_statistics(records, fields))  # type: ignore[arg-type]
    return 0


def cmd_dataset_dedup(args: Any) -> int:
    from .dataset.processing import deduplicate_dataset

    records, code = _load_records(args.file)
    if code is not None:
        return code
    keys = [k.strip() for k in args.keys.split(",") if k.strip()]
    if not keys:
        return _err("--keys: serve almeno una chiave")
    deduped = deduplicate_dataset(records, keys)  # type: ignore[arg-type]
    _emit({"input_count": len(records), "output_count": len(deduped), "records": deduped})  # type: ignore[arg-type]
    return 0


def cmd_dataset_merge(args: Any) -> int:
    from .dataset.processing import merge_datasets

    left, code = _load_records(args.left)
    if code is not None:
        return code
    right, code = _load_records(args.right)
    if code is not None:
        return code
    merged = merge_datasets(left, right, key=args.key, strategy=args.strategy)  # type: ignore[arg-type]
    _emit({"left_count": len(left), "right_count": len(right), "merged_count": len(merged), "records": merged})  # type: ignore[arg-type]
    return 0


def cmd_dataset_anomalies(args: Any) -> int:
    from .dataset.processing import detect_anomalies

    records, code = _load_records(args.file)
    if code is not None:
        return code
    if args.threshold <= 0:
        return _err("--threshold deve essere positivo")
    _emit(
        {
            "field": args.field,
            "method": args.method,
            "anomalies": detect_anomalies(records, args.field, method=args.method, threshold=args.threshold),  # type: ignore[arg-type]
        }
    )
    return 0


def cmd_dataset_export(args: Any) -> int:
    from .dataset.processing import (
        export_dataset_csv,
        export_dataset_json,
        export_dataset_xml,
    )

    records, code = _load_records(args.file)
    if code is not None:
        return code
    if args.format == "csv":
        text = export_dataset_csv(records)  # type: ignore[arg-type]
    elif args.format == "xml":
        text = export_dataset_xml(records)  # type: ignore[arg-type]
    else:
        text = export_dataset_json(records)  # type: ignore[arg-type]
    code = _write_output(args.output, text)
    return code if code is not None else 0


# ---------------------------------------------------------------------------
# threat intel
# ---------------------------------------------------------------------------


def cmd_threat_ioc(args: Any) -> int:
    from .threatintel.ioc import analyze_ioc, analyze_iocs

    values = list(args.value or [])
    if args.file:
        data, code = _load_list(args.file, "IOC")
        if code is not None:
            return code
        values += [str(v) for v in data]
    if not values:
        return _err("serve almeno un IOC come argomento o --file con una lista JSON")
    results = analyze_iocs(values) if len(values) > 1 else [analyze_ioc(values[0])]
    _emit({"count": len(results), "results": results})
    return 0


def cmd_threat_phishing(args: Any) -> int:
    from .threatintel.ioc import analyze_phishing

    page_text = ""
    if args.page_text_file:
        try:
            with open(args.page_text_file, encoding="utf-8") as handle:
                page_text = handle.read()
        except OSError as exc:
            return _file_err(str(exc))
    _emit(analyze_phishing(args.url, page_text=page_text, claimed_brand=args.brand or ""))
    return 0


def cmd_threat_brand(args: Any) -> int:
    from .threatintel.ioc import analyze_brand_abuse

    brands = [b.strip() for b in args.brands.split(",") if b.strip()]
    if not brands:
        return _err("--brands: serve almeno un marchio")
    _emit(analyze_brand_abuse(args.domain, brands))
    return 0


def cmd_threat_wallet(args: Any) -> int:
    from .threatintel.ioc import validate_wallet_indicator

    _emit(validate_wallet_indicator(args.address))
    return 0


def cmd_threat_fraud_report(args: Any) -> int:
    from .threatintel.ioc import generate_fraud_report

    indicators, code = _load_list(args.indicators, "indicatore")
    if code is not None:
        return code
    if any(not isinstance(item, Mapping) for item in indicators):  # type: ignore[union-attr]
        return _err("--indicators: ogni indicatore deve essere un oggetto JSON")
    _emit(generate_fraud_report(args.case_id, indicators, analyst=args.analyst or ""))  # type: ignore[arg-type]
    return 0


def _http_client() -> Any:
    from .sources.http_client import HttpClientAdapter

    return HttpClientAdapter(timeout=10, retries=0, delay=0.4)


def _api_key(name: str) -> str | None:
    from .config import Config

    return Config().api_key(name)


def cmd_threat_abusech(args: Any) -> int:
    from .sources.abusech import AbuseChConfig, AbuseChSource

    result = AbuseChSource(
        _http_client(), AbuseChConfig(api_key=_api_key("ABUSECH_API_KEY"))
    ).lookup(args.target)
    if result.status.status == "skipped":
        return _err(result.status.reason or "abuse.ch disabilitato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "abuse.ch non disponibile")
    _emit(result.data)
    return 0


def cmd_threat_securitytrails(args: Any) -> int:
    from .sources.securitytrails import (
        SecurityTrailsConfig,
        SecurityTrailsSource,
    )

    source = SecurityTrailsSource(
        _http_client(),
        SecurityTrailsConfig(api_key=_api_key("SECURITYTRAILS_API_KEY")),
    )
    if args.whois_history:
        result = source.whois_history(args.domain)
    elif args.whois:
        result = source.whois(args.domain)
    else:
        result = source.lookup(args.domain)
    if result.status.status == "skipped":
        return _err(result.status.reason or "SecurityTrails disabilitato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "SecurityTrails non disponibile")
    _emit(result.data)
    return 0


def cmd_threat_crtsh(args: Any) -> int:
    from .sources.crtsh import CrtShSource

    source = CrtShSource(_http_client())
    if args.org:
        result = source.organization_search(args.org)
    elif args.domain:
        result = source.subdomains(args.domain)
    else:
        return _err("serve un dominio oppure --org <nome organizzazione>")
    if not result.ok or result.data is None:
        return _err(result.status.error or "crt.sh non disponibile")
    _emit(result.data)
    return 0


def cmd_threat_harvester(args: Any) -> int:
    from .scanners._common import process_source
    from .scanners.domain import _parse_theharvester
    from .sources.process_runner import SubprocessRunner

    result = process_source(
        SubprocessRunner(),
        "theharvester",
        ["theHarvester", "-d", args.domain, "-b", "all"],
        600.0,
        label="osintr:theharvester",
    )
    if result.status.status == "skipped":
        return _err(result.status.reason or "theHarvester non installato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "theHarvester non disponibile")
    _emit(_parse_theharvester(result.data, args.domain))
    return 0


def _emit_source(result: Any, label: str) -> int:
    if result.status.status == "skipped":
        return _err(result.status.reason or f"{label} disabilitato")
    if not result.ok or result.data is None:
        return _err(result.status.error or f"{label} non disponibile")
    _emit(result.data)
    return 0


def cmd_threat_bitcoin(args: Any) -> int:
    from .sources.bitcoin import BitcoinSource

    return _emit_source(
        BitcoinSource(_http_client()).address(args.address),
        "mempool.space (Bitcoin)",
    )


def cmd_threat_gleif(args: Any) -> int:
    from .sources.gleif import GleifSource

    return _emit_source(GleifSource(_http_client()).search(args.name), "GLEIF")


def cmd_threat_regulators(args: Any) -> int:
    from .sources.regulators import RegulatorsSource

    return _emit_source(
        RegulatorsSource(_http_client()).search(args.query),
        "Registri ESMA/CONSOB",
    )


def cmd_threat_portugal(args: Any) -> int:
    from .sources.portugal_registry import PortugalRegistrySource

    return _emit_source(
        PortugalRegistrySource(_http_client()).by_nif(args.nif),
        "Registro societario portoghese",
    )


def cmd_threat_icij(args: Any) -> int:
    from .sources.icij import IcijSource

    return _emit_source(
        IcijSource(_http_client()).search(args.name), "ICIJ Offshore Leaks"
    )


def cmd_threat_ripestat(args: Any) -> int:
    from .sources.ripestat import RipeStatSource

    return _emit_source(
        RipeStatSource(_http_client()).lookup(args.resource), "RIPEstat"
    )


def cmd_threat_hackertarget(args: Any) -> int:
    from .sources.hackertarget import HackerTargetSource

    source = HackerTargetSource(_http_client())
    if args.hosts:
        result = source.host_search(args.target)
    else:
        result = source.reverse_ip(args.target)
    return _emit_source(result, "HackerTarget")


def cmd_threat_breach(args: Any) -> int:
    from .sources.breach import LeakCheckSource

    return _emit_source(
        LeakCheckSource(_http_client()).lookup(args.email), "LeakCheck"
    )


def cmd_threat_hudsonrock(args: Any) -> int:
    from .sources.hudsonrock import HudsonRockSource

    source = HudsonRockSource(_http_client())
    if args.username:
        result = source.username(args.target)
    elif args.domain:
        result = source.domain(args.target)
    else:
        result = source.email(args.target)
    return _emit_source(result, "Hudson Rock")


def cmd_threat_hunter(args: Any) -> int:
    from .sources.hunter import HunterConfig, HunterSource

    result = HunterSource(
        _http_client(), HunterConfig(api_key=_api_key("HUNTER_API_KEY"))
    ).domain_search(args.domain)
    return _emit_source(result, "Hunter.io")


def _parse_bbox(text: str) -> tuple[float, float, float, float] | None:
    parts = [p.strip() for p in (text or "").split(",")]
    if len(parts) != 4:
        return None
    try:
        values = tuple(float(p) for p in parts)
    except ValueError:
        return None
    return values  # type: ignore[return-value]


def cmd_geo_flight(args: Any) -> int:
    from .sources.opensky import OpenSkySource

    source = OpenSkySource(_http_client())
    if args.icao24:
        result = source.by_icao24(args.icao24)
    elif args.bbox:
        bbox = _parse_bbox(args.bbox)
        if bbox is None:
            return _err("--bbox: atteso lamin,lomin,lamax,lomax")
        result = source.by_bbox(*bbox, callsign=args.callsign)
    else:
        return _err("serve --icao24 <codice> oppure --bbox lamin,lomin,lamax,lomax")
    return _emit_source(result, "OpenSky")


def cmd_geo_vessel(args: Any) -> int:
    from .sources.ais import AisSource

    source = AisSource(_http_client())
    if args.mmsi:
        result = source.by_mmsi(args.mmsi)
    elif args.name:
        result = source.search_name(args.name)
    elif args.bbox:
        bbox = _parse_bbox(args.bbox)
        if bbox is None:
            return _err("--bbox: atteso minlat,minlon,maxlat,maxlon")
        result = source.by_bbox(*bbox)
    else:
        return _err("serve --mmsi, --name oppure --bbox minlat,minlon,maxlat,maxlon")
    return _emit_source(result, "Open Waters AIS")


def cmd_geo_stats(args: Any) -> int:
    from .sources.statistics import StatisticsSource

    source = StatisticsSource(_http_client())
    if args.ine_serie:
        result = source.ine_series(args.ine_serie)
        return _emit_source(result, "INE Spagna")
    return _emit_source(source.eurostat(args.geo), "Eurostat")


def cmd_geo_insar(args: Any) -> int:
    from .sources.insar import format_insar_text, insar_report

    if args.coordinate:
        try:
            lat, lon = (float(part) for part in args.coordinate.split(","))
        except ValueError:
            return _err("--coordinate: attese 'lat,lon' decimali")
    elif args.lat is not None and args.lon is not None:
        lat, lon = args.lat, args.lon
    else:
        return _err("serve --coordinate 'lat,lon' oppure --lat e --lon")
    result = insar_report(
        lat,
        lon,
        radius_m=args.radius_m,
        source=args.source,
        egms_csv=args.egms_csv,
        http=_http_client(),
        hyp3_submit=args.hyp3_submit,
        granules=args.granule,
        hyp3_job_id=args.hyp3_job,
    )
    if not result.ok or result.data is None:
        return _err(result.status.error or "InSAR non disponibile")
    if args.format == "json":
        _emit(result.data)
    else:
        print(format_insar_text(result.data))
    return 0


def cmd_radio_opencellid(args: Any) -> int:
    from .sources.opencellid import OpenCellIdConfig, OpenCellIdSource

    source = OpenCellIdSource(
        _http_client(),
        OpenCellIdConfig(api_key=_api_key("OPENCELLID_API_KEY")),
    )
    if args.bbox:
        bbox = _parse_bbox(args.bbox)
        if bbox is None:
            return _err("--bbox: atteso minlat,minlon,maxlat,maxlon")
        result = source.in_area(*bbox)
    elif None not in (args.mcc, args.mnc, args.lac, args.cid):
        result = source.cell(args.mcc, args.mnc, args.lac, args.cid)
    else:
        return _err("serve --mcc/--mnc/--lac/--cid oppure --bbox")
    return _emit_source(result, "OpenCelliD")


def cmd_threat_cve(args: Any) -> int:
    from .sources.kev_epss import KevEpssSource

    return _emit_source(
        KevEpssSource(_http_client()).lookup(args.cve), "CISA KEV / EPSS"
    )


def cmd_threat_edgar(args: Any) -> int:
    from .sources.edgar import EdgarSource

    source = EdgarSource(_http_client())
    if args.cik:
        result = source.submissions(args.cik)
    else:
        result = source.search(args.name)
    return _emit_source(result, "SEC EDGAR")


# ---------------------------------------------------------------------------
# social (solo contenuti pubblici)
# ---------------------------------------------------------------------------


def cmd_social_analyze(args: Any) -> int:
    from .social.public import PublicPost, analyze_public_content

    data, code = _load_list(args.file, "post pubblico")
    if code is not None:
        return code
    try:
        posts = [PublicPost(**item) for item in data if isinstance(item, Mapping)]  # type: ignore[union-attr]
    except (TypeError, ValueError) as exc:
        return _err(f"{args.file}: post non valido: {exc}")
    if len(posts) != len(data):  # type: ignore[arg-type]
        return _err(f"{args.file}: ogni post deve essere un oggetto JSON")
    _emit(analyze_public_content(posts))
    return 0


def cmd_social_impersonation(args: Any) -> int:
    from .social.public import BrandProfile, detect_brand_impersonation

    candidate, code = _load_json_arg(args.candidate)
    if code is not None:
        return code
    if not isinstance(candidate, Mapping):
        return _err("--candidate: atteso un oggetto JSON")
    brand = BrandProfile(
        name=args.brand,
        official_handles=tuple(args.handle or ()),
        official_domains=tuple(args.domain or ()),
    )
    _emit(detect_brand_impersonation(candidate, brand))
    return 0


def cmd_social_scam(args: Any) -> int:
    from .social.public import scam_account_indicators

    profile, code = _load_json_arg(args.profile)
    if code is not None:
        return code
    if not isinstance(profile, Mapping):
        return _err("--profile: atteso un oggetto JSON")
    _emit(scam_account_indicators(profile))
    return 0


def cmd_social_maigret(args: Any) -> int:
    from .scanners._common import process_source
    from .scanners.username import _parse_maigret
    from .sources.process_runner import SubprocessRunner

    # Nota (verificato live 2026-12-11): maigret 0.6.7 NON ha
    # --print-found (stampa i trovati di default): non aggiungerlo.
    result = process_source(
        SubprocessRunner(),
        "maigret",
        [
            "maigret",
            args.username,
            "--top-sites",
            str(args.top_sites),
            "--timeout",
            "10",
            "--no-color",
            "--no-progressbar",
        ],
        900.0,
        label="osintr:maigret",
    )
    if result.status.status == "skipped":
        return _err(result.status.reason or "maigret non installato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "maigret non disponibile")
    _emit(_parse_maigret(result.data))
    return 0


def cmd_social_sherlock(args: Any) -> int:
    from .scanners._common import process_source
    from .scanners.username import _parse_sherlock
    from .sources.process_runner import SubprocessRunner

    result = process_source(
        SubprocessRunner(),
        "sherlock",
        [
            "sherlock",
            args.username,
            "--timeout",
            "15",
            "--print-found",
            "--no-color",
        ],
        600.0,
        label="osintr:sherlock",
    )
    if result.status.status == "skipped":
        return _err(result.status.reason or "sherlock non installato")
    if not result.ok or result.data is None:
        return _err(result.status.error or "sherlock non disponibile")
    _emit(_parse_sherlock(result.data))
    return 0


def cmd_social_arcticshift(args: Any) -> int:
    from .sources.arcticshift import ArcticShiftSource

    return _emit_source(
        ArcticShiftSource(_http_client()).lookup(args.username),
        "Arctic Shift (Reddit)",
    )


# ---------------------------------------------------------------------------
# media
# ---------------------------------------------------------------------------


def cmd_media_exif(args: Any) -> int:
    from .media.exif_local import exif_to_position_record, extract_exif_from_file

    try:
        exif = extract_exif_from_file(args.file)
    except ValueError as exc:
        return _err(str(exc))
    result: dict[str, Any] = {"file": args.file, "exif": exif}
    try:
        record = exif_to_position_record(exif)
    except ValueError:
        record = None
    if record is not None:
        result["position_record"] = record.to_dict()
    _emit(result)
    return 0


def cmd_media_pdf(args: Any) -> int:
    from .media.pdf_metadata import extract_pdf_metadata_from_file

    try:
        metadata = extract_pdf_metadata_from_file(args.file)
    except ValueError as exc:
        return _err(str(exc))
    _emit({"file": args.file, "pdf": metadata})
    return 0


def cmd_media_image(args: Any) -> int:
    from .media.images import (
        analyze_image_format,
        analyze_image_integrity,
        compare_images,
        image_sha256,
        prepare_reverse_image_search,
    )

    if not os.path.exists(args.file):
        return _file_err(f"file non trovato: {args.file}")
    try:
        with open(args.file, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return _file_err(str(exc))
    result: dict[str, Any] = {
        "file": args.file,
        "sha256": image_sha256(data),
        "size_bytes": len(data),
        "format": analyze_image_format(data[:64]),
    }
    if args.metadata:
        metadata, code = _load_json_arg(args.metadata)
        if code is not None:
            return code
        if not isinstance(metadata, Mapping):
            return _err("--metadata: atteso un oggetto JSON")
        result["integrity"] = analyze_image_integrity(metadata)
    if args.reverse_url:
        result["reverse_search"] = prepare_reverse_image_search(args.reverse_url)
    if args.compare_hash:
        result["comparison"] = compare_images(
            image_sha256(data), args.compare_hash
        )
    _emit(result)
    return 0


def cmd_media_video(args: Any) -> int:
    from .media.video import (
        analyze_video_metadata,
        normalize_ocr_text,
        validate_ocr_result,
    )

    metadata, code = _load_json_arg(args.metadata)
    if code is not None:
        return code
    if not isinstance(metadata, Mapping):
        return _err("--metadata: atteso un oggetto JSON")
    result: dict[str, Any] = {"metadata_analysis": analyze_video_metadata(metadata)}
    if args.ocr_text is not None:
        ocr = normalize_ocr_text(args.ocr_text, engine=args.ocr_engine)
        result["ocr"] = _jsonable(ocr)
        result["ocr_validation"] = validate_ocr_result(ocr)
    _emit(result)
    return 0


def cmd_media_report(args: Any) -> int:
    from .media.reports import generate_media_report, media_report_to_markdown

    items, code = _load_list(args.items, "elemento multimediale")
    if code is not None:
        return code
    if any(not isinstance(item, Mapping) for item in items):  # type: ignore[union-attr]
        return _err("--items: ogni elemento deve essere un oggetto JSON")
    report = generate_media_report(args.title, items, summary=args.summary or "")  # type: ignore[arg-type]
    if args.format == "markdown":
        code = _write_output(args.output, media_report_to_markdown(report))
        return code if code is not None else 0
    _emit(report.to_dict())
    return 0


def cmd_media_email(args: Any) -> int:
    from .media.email_forensics import analyze_eml_file

    try:
        result = analyze_eml_file(args.file)
    except ValueError as exc:
        return _file_err(str(exc))
    if args.case_ref:
        _record_forensics_case(args.case_ref, "email", args.file, result)
    _emit({"email_forensics": result})
    return 0


def cmd_media_document(args: Any) -> int:
    from .media.document_forensics import analyze_document_file

    try:
        result = analyze_document_file(args.file)
    except ValueError as exc:
        return _file_err(str(exc))
    if args.case_ref:
        _record_forensics_case(args.case_ref, "documento", args.file, result)
    _emit({"document_forensics": result})
    return 0


def _record_forensics_case(ref: str, kind: str, path: str, result: Mapping[str, Any]) -> None:
    try:
        from .persistence.cases import CaseStore

        codes = [f.get("code") for f in result.get("findings") or []]
        CaseStore().record_event(
            ref, f"forensics-{kind}", path, kind,
            f"forensics {kind} {path}: {', '.join(codes) or 'nessun segnale'}",
            path, {"sha256": result.get("sha256"), "finding_codes": codes},
        )
    except Exception:
        pass  # registrazione caso mai bloccante


# ---------------------------------------------------------------------------
# case / watch / timeline da report (0.11.0)
# ---------------------------------------------------------------------------


def _backup_passphrase(*, confirm: bool = False) -> str | None:
    env_value = os.environ.get("OSINTR_BACKUP_PASSPHRASE")
    if env_value:
        return env_value
    if not sys.stdin.isatty():
        return None
    import getpass

    value = getpass.getpass("Passphrase backup (non viene salvata): ")
    if confirm:
        again = getpass.getpass("Ripeti passphrase backup: ")
        if value != again:
            raise ValueError("passphrase backup non coincidenti")
    return value or None


def cmd_backup(args: Any) -> int:
    from datetime import datetime, timezone

    from .persistence.backup import BackupError, create_backup, restore_backup, verify_backup

    action = args.action
    try:
        if action == "create":
            output = args.output or (
                "osintr-backup-"
                + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                + ".zip"
            )
            passphrase = (
                _backup_passphrase(confirm=True) if args.include_secrets else None
            )
            result = create_backup(
                output,
                config_dir=args.config_dir,
                cases_db=args.cases_db,
                include_secrets=args.include_secrets,
                passphrase=passphrase,
                overwrite=args.overwrite,
            )
        elif action == "verify":
            passphrase = _backup_passphrase() if args.check_secrets else None
            result = verify_backup(
                args.archive, passphrase=passphrase, check_secrets=args.check_secrets
            )
        elif action == "restore":
            # Prima verifica senza segreti: prompt solo se davvero cifrati.
            summary = verify_backup(args.archive)
            passphrase = (
                _backup_passphrase()
                if summary.get("secret_config_keys_encrypted")
                else None
            )
            result = restore_backup(
                args.archive,
                config_dir=args.config_dir,
                cases_db=args.cases_db,
                passphrase=passphrase,
                overwrite=args.overwrite,
            )
        else:
            return _err(f"azione backup non valida: {action}")
    except BackupError as exc:
        return _err(str(exc))
    except (EOFError, KeyboardInterrupt):
        return _err("backup interrotto: passphrase non inserita")
    except ValueError as exc:
        return _err(str(exc))
    except OSError as exc:
        return _file_err(f"backup non riuscito: {exc}")
    _emit(result)
    return 0


def _safe_report_obj(value: Any) -> Any:
    """Redazione report: pattern generici + valori chiave noti esatti.

    Le note caso possono contenere una chiave incollata senza etichetta:
    il solo pattern ``NOME_API_KEY=...`` non basta. I valori noti vengono
    letti localmente e mai stampati; stringhe lunghe non vengono troncate.
    """

    from .analysis.graph_model import redact_obj
    from .config import CONFIG_KEYS, Config

    safe = redact_obj(value, limit=100_000)
    try:
        config = Config()
        values = {
            cleaned
            for name, _desc, _url in CONFIG_KEYS
            if (raw := config.api_key(name))
            for cleaned in (raw, "".join(raw.split()))
            if len(cleaned) >= 8
        }
    except Exception:
        values = set()
    if not values:
        return safe

    def walk(item: Any) -> Any:
        if isinstance(item, Mapping):
            return {str(k): walk(v) for k, v in item.items()}
        if isinstance(item, list):
            return [walk(v) for v in item]
        if isinstance(item, str):
            out = item
            for secret in sorted(values, key=len, reverse=True):
                out = out.replace(secret, "[redatto]")
            return out
        return item

    return walk(safe)


def cmd_case_list(args: Any) -> int:
    from .persistence.cases import CaseStore

    try:
        cases = CaseStore().list_cases(status=getattr(args, "status", None))
    except ValueError as exc:
        return _err(str(exc))
    _emit(_safe_report_obj({"casi": cases}))
    return 0


def cmd_case_show(args: Any) -> int:
    from .persistence.cases import CaseStore, case_to_markdown

    case = CaseStore().show_case(args.ref)
    if case is None:
        return _err(f"caso non trovato: {args.ref} (vedi osintr case list)")
    if args.format == "markdown":
        code = _write_output(args.output, case_to_markdown(_safe_report_obj(case)))
        return code if code is not None else 0
    _emit(_safe_report_obj(case))
    return 0


def cmd_case_create(args: Any) -> int:
    from .persistence.cases import CaseStore

    try:
        case = CaseStore().ensure_case(
            args.ref, title=args.title or "", notes=args.notes or "",
            status=getattr(args, "status", None),
        )
    except ValueError as exc:
        return _err(str(exc))
    _emit(_safe_report_obj(case))
    return 0


def cmd_case_note(args: Any, kind: str = "nota") -> int:
    from .persistence.cases import CaseStore

    try:
        note = CaseStore().add_note(
            args.ref, args.text, kind=kind,
            rationale=getattr(args, "motivo", None) or "",
            author=getattr(args, "author", None) or "",
            target=getattr(args, "target", None) or "",
        )
    except ValueError as exc:
        return _err(str(exc))
    _emit(_safe_report_obj({"caso": args.ref.strip(), kind: note}))
    return 0


def cmd_case_status(args: Any) -> int:
    from .persistence.cases import CaseStore

    try:
        case = CaseStore().set_status(args.ref, args.status)
    except ValueError as exc:
        return _err(str(exc))
    if case is None:
        return _err(f"caso non trovato: {args.ref} (vedi osintr case list)")
    _emit({"caso": case["ref"], "stato": case.get("status")})
    return 0


def _case_reports(case: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Report JSON collegati agli eventi del caso, se ancora su disco."""

    reports: dict[str, dict[str, Any]] = {}
    for event in case.get("events") or []:
        path = event.get("path") or ""
        if path.endswith(".json") and os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as handle:
                    report = json.load(handle)
            except (OSError, ValueError):
                continue
            if isinstance(report, Mapping) and report.get("mode") != "pivot":
                target = str(
                    report.get("target_normalized") or report.get("target")
                    or event.get("target") or path
                )
                reports[target] = dict(report)
    return reports


def cmd_case_export(args: Any) -> int:
    from .analysis.timeline_extract import merge_timelines, timeline_to_markdown
    from .persistence.cases import CaseStore, case_to_markdown

    store = CaseStore()
    case = store.show_case(args.ref)
    if case is None:
        return _err(f"caso non trovato: {args.ref} (vedi osintr case list)")
    if args.format in {"html", "stix", "misp", "csv", "jsonl", "graphml"}:  # json resta caso, ma sempre redatto
        from .analysis.graph_model import model_from_case
        from .analysis.interop_export import render_export

        model = model_from_case(case, _case_reports(case))
        text = render_export(
            model,
            args.format,
            tlp=getattr(args, "tlp", "TLP:AMBER"),
            csv_section=getattr(args, "csv_section", "entities"),
        )
        code = _write_output(args.output, text)
        return code if code is not None else 0
    timelines = []
    for event in case.get("events") or []:
        path = event.get("path") or ""
        if path.endswith(".json") and os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as handle:
                    report = json.load(handle)
            except (OSError, ValueError):
                continue
            if isinstance(report, Mapping) and isinstance(report.get("timeline"), list):
                timelines.append(report["timeline"])
    case["timeline"] = merge_timelines(*timelines)
    from .analysis.graph_model import redact_text

    safe_case = _safe_report_obj(case)
    if args.format == "markdown":
        text = case_to_markdown(safe_case) + "\n" + timeline_to_markdown(
            safe_case["timeline"],
            title=f"Timeline caso {redact_text(args.ref, limit=200)}",
        )
        code = _write_output(args.output, text)
        return code if code is not None else 0
    if args.output:
        code = _write_output(
            args.output,
            json.dumps(safe_case, indent=2, ensure_ascii=False, default=str),
        )
        return code if code is not None else 0
    _emit(safe_case)
    return 0


def cmd_export(args: Any, fmt: str) -> int:
    """Export offline da report/pivot/caso: html|stix|misp|csv|json|jsonl|graphml."""

    from .analysis.graph_model import (
        detect_and_build,
        model_from_case,
        model_from_pivot,
        model_from_reports,
    )
    from .analysis.interop_export import render_export

    if getattr(args, "case", None):
        from .persistence.cases import CaseStore

        case = CaseStore().show_case(args.case)
        if case is None:
            return _err(f"caso non trovato: {args.case} (vedi osintr case list)")
        model = model_from_case(case, _case_reports(case), analyst=args.analyst or "")
    else:
        if not args.files:
            return _err(
                "specifica almeno un file JSON salvato (report, pivot o caso) "
                "oppure --case RIFERIMENTO"
            )
        payloads: list[Mapping[str, Any]] = []
        for path in args.files:
            data, code = _load_json_arg(path)
            if code is not None:
                return code
            if not isinstance(data, Mapping):
                return _err(f"{path}: atteso un oggetto JSON (report, pivot o caso)")
            payloads.append(data)
        if len(payloads) == 1:
            payload = payloads[0]
            if payload.get("mode") == "pivot":
                linked: dict[str, dict[str, Any]] = {}
                for node in payload.get("nodes") or []:
                    if not isinstance(node, Mapping):
                        continue
                    report_path = str(node.get("report_json") or "")
                    if report_path.endswith(".json") and os.path.isfile(report_path):
                        try:
                            with open(report_path, encoding="utf-8") as handle:
                                report = json.load(handle)
                        except (OSError, ValueError):
                            continue
                        if isinstance(report, Mapping):
                            linked[str(node.get("target"))] = dict(report)
                model = model_from_pivot(
                    payload,
                    linked,
                    title=args.title or "",
                    case_ref=args.case_ref or "",
                    analyst=args.analyst or "",
                )
            else:
                model = detect_and_build(
                    payload,
                    title=args.title or "",
                    case_ref=args.case_ref or "",
                    analyst=args.analyst or "",
                )
        else:
            reports: dict[str, dict[str, Any]] = {}
            for payload in payloads:
                target = str(
                    payload.get("target_normalized") or payload.get("target")
                    or f"target-{len(reports) + 1}"
                )
                reports[target] = dict(payload)
            model = model_from_reports(
                reports,
                title=args.title or "Rapporto di rete",
                case_ref=args.case_ref or "",
                analyst=args.analyst or "",
            )
    text = render_export(
        model, fmt, tlp=args.tlp, csv_section=args.csv_section
    )
    code = _write_output(args.output, text)
    return code if code is not None else 0


def cmd_watch_list(args: Any) -> int:
    from .persistence.cases import CaseStore

    _emit({"watch": CaseStore().list_snapshots()})
    return 0


def cmd_watch_diff(args: Any) -> int:
    from .analysis.watch import diff_states, render_watch_diff, snapshot_state

    reports = []
    for path in (args.old, args.new):
        data, code = _load_json_arg(path)
        if code is not None:
            return code
        if not isinstance(data, Mapping):
            return _err(f"{path}: atteso un report JSON di scansione")
        reports.append(data)
    diff = diff_states(snapshot_state(reports[0]), snapshot_state(reports[1]))
    if args.format == "text":
        print(render_watch_diff(diff))
        return 0
    _emit(diff)
    return 0


def cmd_timeline_from_report(args: Any) -> int:
    from .analysis.timeline_extract import (
        extract_timeline,
        merge_timelines,
        timeline_to_markdown,
    )

    timelines = []
    for path in args.file:
        data, code = _load_json_arg(path)
        if code is not None:
            return code
        if not isinstance(data, Mapping):
            return _err(f"{path}: atteso un report JSON di scansione")
        timelines.append(
            data["timeline"] if isinstance(data.get("timeline"), list)
            else extract_timeline(data)
        )
    events = merge_timelines(*timelines)
    if args.format == "markdown":
        code = _write_output(args.output, timeline_to_markdown(events))
        return code if code is not None else 0
    _emit({"timeline": events})
    return 0



def cmd_case_compare(args: Any) -> int:
    from .analysis.case_compare import compare_case_scans, render_case_compare
    from .persistence.cases import CaseStore
    case = CaseStore().show_case(args.ref)
    if case is None:
        return _err(f"caso non trovato: {args.ref} (vedi osintr case list)")
    comparison = _safe_report_obj(compare_case_scans(case))
    if args.format == "text":
        code = _write_output(args.output, render_case_compare(comparison))
        return code if code is not None else 0
    if args.output:
        code = _write_output(args.output, json.dumps(comparison, indent=2, ensure_ascii=False, default=str))
        return code if code is not None else 0
    _emit(comparison); return 0

def cmd_watch_alerts(args: Any) -> int:
    from .analysis.watch_alerts import list_watch_alerts
    _emit({"alerts": list_watch_alerts(case_ref=args.case_ref, target=args.target, acknowledged=False if args.unacknowledged else None, limit=args.limit), "invio_automatico": False}); return 0

def cmd_watch_ack(args: Any) -> int:
    from .analysis.watch_alerts import acknowledge_all_watch_alerts, acknowledge_watch_alert
    if args.all:
        _emit({"acknowledged": acknowledge_all_watch_alerts(case_ref=args.case_ref, target=args.target)}); return 0
    if not args.alert_id:
        return _err("specifica ID alert oppure --all")
    alert = acknowledge_watch_alert(args.alert_id)
    if alert is None:
        return _err(f"alert non trovato: {args.alert_id}")
    _emit(alert); return 0

def cmd_crypto_labels(args: Any) -> int:
    from .analysis.crypto_dataset import PUBLIC_SOURCES, export_file, import_file, load_dataset, update_from_file, update_from_url
    action = args.action
    if action == "sources":
        _emit({"sources": [_jsonable(x) for x in PUBLIC_SOURCES], "auto_download": False}); return 0
    if action == "list":
        ds = load_dataset(args.dataset); _emit({"dataset": args.dataset or "default", "stats": ds.stats(), "labels": [x.to_dict() for x in ds.labels]}); return 0
    if action == "validate":
        ds = import_file(args.file); _emit({"valid": True, "stats": ds.stats()}); return 0
    if action == "import":
        result = update_from_file(args.file, args.dataset, on_conflict=args.on_conflict); _emit(_jsonable(result)); return 0
    if action == "export":
        ds = load_dataset(args.dataset); _emit({"exported": str(export_file(ds, args.file)), "stats": ds.stats()}); return 0
    if action == "update-url":
        result = update_from_url(args.url, args.dataset, expected_sha256=args.sha256, on_conflict=args.on_conflict); _emit(_jsonable(result)); return 0
    return _err(f"azione crypto-labels non valida: {action}")

def _read_text(path):
    with open(path, encoding="utf-8", errors="replace") as h: return h.read()

def cmd_forge(args):
    from .analysis import forge
    a=args.action
    if a=="citations":
        d,code=_load_json_arg(args.file)
        if code is not None: return code
        _emit(forge.validate_claim_citations(d.get("claims",[]), d.get("sources",[]), base_dir=args.base_dir, require_quote=args.require_quote, require_hash=args.require_hash)); return 0
    if a=="independence":
        d,code=_load_json_arg(args.file)
        if code is not None: return code
        _emit(forge.assess_source_independence(d.get("sources",d) if isinstance(d,dict) else d)); return 0
    if a=="compare":
        old=_read_text(args.old); new=_read_text(args.new)
        kind=args.kind
        if kind in ("json","report_json"):
            old=json.loads(old); new=json.loads(new)
        _emit(forge.compare_versions(old,new,kind=kind)); return 0
    if a=="hypotheses":
        d,code=_load_json_arg(args.file)
        if code is not None: return code
        _emit({"validation":forge.validate_hypotheses(d.get("hypotheses",[]),d.get("evidence",[])),"scoring":forge.score_hypotheses(d.get("hypotheses",[]),d.get("evidence",[]))}); return 0
    if a=="contradictions":
        d,code=_load_json_arg(args.file)
        if code is not None: return code
        _emit(forge.find_contradictions(d.get("assertions",d) if isinstance(d,dict) else d)); return 0
    if a=="subtitles":
        text=_read_text(args.file); parsed=forge.parse_subtitles(text)
        _emit(forge.search_subtitles(parsed,args.query,context_cues=args.context) if args.query else parsed); return 0
    if a=="document":
        _emit(forge.document_file_metadata(args.file)); return 0
    if a=="browser-history":
        if not args.opt_in: return _err("storico browser solo locale e opt-in: aggiungi --opt-in")
        _emit(forge.parse_browser_history_export(_read_text(args.file),opt_in=True,include_titles=args.include_titles,include_urls=args.include_urls,include_query=args.include_query,aggregate_by_domain=args.aggregate)); return 0
    if a=="case-export":
        _emit(forge.export_case_archive(args.source,args.output)); return 0
    if a=="case-verify":
        _emit(forge.verify_case_archive(args.archive)); return 0
    if a=="case-import":
        _emit(forge.import_case_archive(args.archive,args.destination,overwrite=args.overwrite)); return 0
    return _err(f"azione forge non valida: {a}")

def cmd_identity(args):
    from .analysis import feed_ideas as fi
    a=args.action
    if a=="pivots":
        d,code=_load_json_arg(args.file)
        if code is not None: return code
        _emit(fi.review_identity_pivots(d,seed=args.seed,seed_kind=args.seed_kind,limit=args.limit)); return 0
    if a=="ghost":
        _emit(fi.ghost_identity(args.seed,kind=args.kind)); return 0
    if a=="ghost-control":
        real,code=_load_json_arg(args.real)
        if code is not None: return code
        ghost,code=_load_json_arg(args.ghost)
        if code is not None: return code
        _emit(fi.apply_ghost_control(real,ghost,seed=args.seed,ghost_kind=args.kind,real_seed=args.real_seed)); return 0
    if a=="wildcard":
        import ipaddress, socket, sys, time
        from .sources.doh import resolve_doh
        from .sources.http_client import HttpClientAdapter
        def resolver(host,record_type,timeout):
            # Budget condiviso: Google, poi Cloudflare, poi DNS sistema
            # dichiarato. La deadline dura in probe_dns_wildcard resta la
            # garanzia finale anche se una chiamata resta bloccata.
            deadline=time.monotonic()+max(float(timeout),0.1)
            attempts=[]
            for provider in ("Google","Cloudflare"):
                remaining=deadline-time.monotonic()
                if remaining<=0.15: break
                # Lascia spazio al fallback successivo/sistema.
                budget=max(0.2,min(remaining*0.45,remaining-0.1))
                http=HttpClientAdapter(timeout=budget,retries=0,delay=0)
                r=resolve_doh(host,record_type,http=http,provider=provider)
                attempts.append({"resolver":f"DoH {provider}","ok":bool(r.addresses),"definitive":bool(getattr(r,"definitive",False)),"error":r.error or None})
                if r.addresses:
                    return {"answers":r.addresses,"resolver":f"DoH {provider}","attempts":attempts}
                if getattr(r,"definitive",False):
                    return {"answers":[],"resolver":f"DoH {provider}","attempts":attempts}
            if record_type in ("A","AAAA"):
                family=socket.AF_INET if record_type=="A" else socket.AF_INET6
                try:
                    infos=socket.getaddrinfo(host,None,family,socket.SOCK_STREAM)
                    found=[]
                    for info in infos:
                        value=str(info[4][0])
                        try: ip=ipaddress.ip_address(value)
                        except ValueError: continue
                        if ip.is_global and value not in found: found.append(value)
                    attempts.append({"resolver":"DNS sistema (fallback dichiarato)","ok":bool(found),"definitive":bool(found),"error":None if found else "nessun indirizzo globale dal DNS sistema (non definitivo: possibile filtro/proxy)"})
                    if found:
                        return {"answers":found,"resolver":"DNS sistema (fallback dichiarato)","attempts":attempts}
                except OSError as exc:
                    attempts.append({"resolver":"DNS sistema (fallback dichiarato)","ok":False,"definitive":False,"error":f"{type(exc).__name__}: {exc}"})
            else:
                attempts.append({"resolver":"DNS sistema (fallback dichiarato)","ok":False,"definitive":False,"error":"CNAME non interrogabile col fallback sistema"})
            detail="; ".join(f"{x['resolver']}: {x['error']}" for x in attempts if x.get("error"))
            raise RuntimeError("resolver wildcard non disponibili: "+detail)
        def progress(message):
            print(message,file=sys.stderr,flush=True)
        _emit(fi.probe_dns_wildcard(args.domain,resolver,seed=args.seed,timeout=args.timeout,progress=progress)); return 0
    if a=="providers":
        _emit(fi.select_keyless_providers(args.target_type,target=args.target,preset=args.preset,include_optional_key=not args.no_optional_key,include_local_tools=not args.no_local_tools,max_providers=args.max,only=args.only,exclude=args.exclude)); return 0
    return _err(f"azione identity non valida: {a}")


def cmd_registries(args: Any) -> int:
    from .sources.country_registries import list_country_registries, search_country_registry
    if args.action == "list":
        _emit({"registries": list_country_registries(), "nota": "CH/Zefix dormiente senza credenziali gratuite UFRC; regolatori indicati per verifica manuale avvisi"}); return 0
    result = search_country_registry(_http_client(), args.country, args.query, identifier=args.identifier, limit=args.limit, register=args.register)
    if result.status.status == "skipped":
        return _err(result.status.reason or "registro non disponibile")
    if not result.ok or result.data is None:
        return _err(result.status.error or "registro non disponibile")
    _emit(result.data); return 0

def cmd_risk_datasets(args: Any) -> int:
    from .analysis.risk_datasets import check_name, export_file, import_file, load_dataset, official_sources, update_from_file, update_from_url
    action=args.action
    if action=="sources":
        _emit({"sources": official_sources(), "auto_download": False, "nota": "formati ufficiali da convertire nello schema v1; nessuna lista scaricata automaticamente"}); return 0
    if action=="list":
        ds=load_dataset(args.dataset); _emit({"dataset": args.dataset or "default", "stats": ds.stats(), "entries": ds.list_entries(category=args.category, source_id=args.source, query=args.query, limit=args.limit)}); return 0
    if action=="validate":
        ds=import_file(args.file); _emit({"valid": True, "stats": ds.stats()}); return 0
    if action=="import":
        _emit(_jsonable(update_from_file(args.file, args.dataset, mode="replace" if args.replace else "merge", on_conflict=args.on_conflict))); return 0
    if action=="export":
        ds=load_dataset(args.dataset); _emit({"exported": str(export_file(ds,args.file)), "stats": ds.stats()}); return 0
    if action=="update-url":
        _emit(_jsonable(update_from_url(args.url,args.dataset,expected_sha256=args.sha256,mode="replace" if args.replace else "merge",on_conflict=args.on_conflict))); return 0
    if action=="check":
        identifiers=[]
        for raw in args.identifier or []:
            if "=" not in raw: return _err("--id deve essere tipo=valore")
            kind,value=raw.split("=",1); identifiers.append({"type":kind,"value":value})
        _emit(_jsonable(check_name(args.name,args.dataset,identifiers=identifiers,date_of_birth=args.dob,country=args.country,entity_type=args.entity_type))); return 0
    return _err(f"azione risk-datasets non valida: {action}")

def cmd_case_report(args: Any) -> int:
    from .persistence.cases import CaseStore
    from .presentation.case_report import CaseReportError, generate_case_report
    case=CaseStore().show_case(args.ref)
    if case is None: return _err(f"caso non trovato: {args.ref} (vedi osintr case list)")
    if not args.html and not args.pdf: return _err("specifica --html FILE e/o --pdf FILE")
    try:
        result=generate_case_report(_safe_report_obj(case),_safe_report_obj(_case_reports(case)),html_path=args.html,pdf_path=args.pdf,case_ref=args.ref,analyst=args.analyst or "",title=args.title or "",lang=getattr(args,"lang","it"))
    except CaseReportError as exc:
        return _file_err(str(exc))
    _emit({k:v for k,v in result.items() if k!="data"}); return 0

def cmd_graph_analyze(args: Any) -> int:
    from .analysis.graph_analytics import analyze_graph, render_graph_analytics
    from .analysis.graph_model import detect_and_build
    data,code=_load_json_arg(args.file)
    if code is not None: return code
    if not isinstance(data,Mapping): return _err(f"{args.file}: atteso JSON report/pivot/grafo")
    model=data if isinstance(data.get("nodes"),list) and isinstance(data.get("edges"),list) else detect_and_build(data)
    analysis=analyze_graph(model,top_n=args.top,exclude_kinds=("case",))
    if args.format=="text":
        code=_write_output(args.output,render_graph_analytics(analysis,top_n=args.top)); return code if code is not None else 0
    if args.output:
        code=_write_output(args.output,json.dumps(analysis,indent=2,ensure_ascii=False,default=str)); return code if code is not None else 0
    _emit(analysis); return 0

def cmd_graph_path(args: Any) -> int:
    from .analysis.graph_analytics import shortest_evidence_path
    from .analysis.graph_model import detect_and_build
    data,code=_load_json_arg(args.file)
    if code is not None: return code
    if not isinstance(data,Mapping): return _err(f"{args.file}: atteso JSON report/pivot/grafo")
    model=data if isinstance(data.get("nodes"),list) and isinstance(data.get("edges"),list) else detect_and_build(data)
    _emit(shortest_evidence_path(model,args.source,args.target,max_hops=args.max_hops)); return 0

def cmd_watch_plan(args: Any) -> int:
    from .analysis.watch_schedule import build_watch_plan, render_watch_plan
    plan=build_watch_plan(args.targets,case_ref=args.case_ref or "",interval=args.interval,time=args.time,weekday=args.weekday,alerts=not args.no_alerts)
    if args.format=="json": _emit(plan); return 0
    code=_write_output(args.output,render_watch_plan(plan,platform=args.platform)); return code if code is not None else 0

def cmd_watch_summary(args: Any) -> int:
    from .analysis.watch_schedule import render_watch_summary, summarize_watch_changes
    summary=summarize_watch_changes(case_ref=args.case_ref,target=args.target,only_unacknowledged=args.unacknowledged)
    if args.format=="json": _emit(summary); return 0
    print(render_watch_summary(summary)); return 0

def cmd_doctor_live_list(args: Any) -> int:
    from .doctor_live import get_catalog
    _emit({"sources":[x.public_dict() for x in get_catalog()], "nota":"nessuna rete; pagati/scelti esclusi dichiarati, non mancanti"}); return 0

def cmd_doctor_live(args: Any) -> int:
    from .app import build_runtime
    from .doctor_live import print_live_doctor_report, run_live_doctor
    report=run_live_doctor(build_runtime(),source_ids=args.source or None,timeout_seconds=args.timeout,workers=args.workers,refresh=args.refresh,include_paid=args.include_paid,cache_path=args.cache_path)
    if args.format=="json": _emit(report.to_dict()); return report.exit_code(strict=args.strict)
    return print_live_doctor_report(report)


def cmd_plugins(args: Any) -> int:
    from .plugins import discover_plugins, read_enable_list, save_enable_list
    enabled = list(read_enable_list())
    discovery = discover_plugins(args.plugin_dir or (), enabled=enabled)
    if args.action in {"enable", "disable"}:
        if not args.name:
            return _err("specifica nome plugin")
        if args.action == "enable":
            # Abilitare un nome non scoperto lascerebbe un consenso
            # dormiente per un futuro plugin con quel nome.
            plugin = discovery.by_name(args.name)
            if plugin is None:
                return _err(f"plugin {args.name} non trovato: non abilitato (controlla nome e --plugin-dir)")
            if args.name not in enabled: enabled.append(args.name)
        if args.action == "disable": enabled = [x for x in enabled if x != args.name]
        save_enable_list(enabled)
        discovery = discover_plugins(args.plugin_dir or (), enabled=enabled)
    sensitive = [
        {"plugin": x.name, "permissions": list(x.manifest.permissions)}
        for x in discovery.plugins
        if x.enabled and {"network", "filesystem"} & set(x.manifest.permissions)
    ]
    _emit({"plugins": [x.to_dict() for x in discovery.plugins], "errors": list(discovery.errors), "enabled": enabled, "default": "disabled", "sandbox": "subprocess+audit hook, non sandbox OS completa", "permessi_sensibili_abilitati": sensitive, "nota_permessi": "network/filesystem dichiarati non sono concessi automaticamente: servono --allow-plugin-network/--allow-plugin-filesystem per singola scansione"})
    return 0

# ---------------------------------------------------------------------------
# graph / correlazione
# ---------------------------------------------------------------------------


def _load_graph(path: str):
    from .analysis.graph import EvidenceGraph, GraphEdge, GraphNode

    data, code = _load_json_arg(path)
    if code is not None:
        return None, code
    if not isinstance(data, Mapping):
        return None, _err(f"{path}: atteso un oggetto JSON con 'nodes' e 'edges'")
    graph = EvidenceGraph()
    try:
        for node in data.get("nodes") or []:
            if not isinstance(node, Mapping):
                return None, _err(f"{path}: ogni nodo deve essere un oggetto JSON")
            graph.add_node(
                GraphNode(
                    node_id=str(node["node_id"]),
                    label=str(node.get("label", node["node_id"])),
                    kind=str(node.get("kind", "")),
                    attributes=dict(node.get("attributes") or {}),
                )
            )
        for edge in data.get("edges") or []:
            if not isinstance(edge, Mapping):
                return None, _err(f"{path}: ogni arco deve essere un oggetto JSON")
            graph.add_edge(
                GraphEdge(
                    source=str(edge["source"]),
                    target=str(edge["target"]),
                    relation=str(edge.get("relation", "linked")),
                    strength=float(edge.get("strength", 0.5)),
                    evidence=tuple(edge.get("evidence") or ()),
                    sources=tuple(edge.get("sources") or ()),
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        return None, _err(f"{path}: grafo non valido: {exc}")
    return graph, None


def cmd_graph_build(args: Any) -> int:
    from .analysis.graph import export_graph_csv, export_graph_json, network_metrics

    graph, code = _load_graph(args.file)
    if code is not None:
        return code
    if args.format == "csv":
        text = export_graph_csv(graph)  # type: ignore[arg-type]
        code = _write_output(args.output, text)
        return code if code is not None else 0
    data = json.loads(export_graph_json(graph))  # type: ignore[arg-type]
    data["metrics"] = network_metrics(graph)  # type: ignore[arg-type]
    _emit(data)
    return 0


def cmd_graph_metrics(args: Any) -> int:
    from .analysis.graph import network_metrics

    graph, code = _load_graph(args.file)
    if code is not None:
        return code
    _emit(network_metrics(graph))  # type: ignore[arg-type]
    return 0


def cmd_graph_clusters(args: Any) -> int:
    from .analysis.graph import analyze_clusters, detect_contradictions

    graph, code = _load_graph(args.file)
    if code is not None:
        return code
    _emit(
        {
            "clusters": analyze_clusters(graph),  # type: ignore[arg-type]
            "contradictions": detect_contradictions(graph),  # type: ignore[arg-type]
        }
    )
    return 0


# ---------------------------------------------------------------------------
# workflow / automazione
# ---------------------------------------------------------------------------


def cmd_workflow_validate(args: Any) -> int:
    from .automation.workflow import validate_workflow

    definition, code = _load_json_arg(args.file)
    if code is not None:
        return code
    if not isinstance(definition, Mapping):
        return _err(f"{args.file}: atteso un oggetto JSON con 'name' e 'steps'")
    _emit({"valid": True, "workflow": validate_workflow(definition)})
    return 0


def cmd_workflow_export(args: Any) -> int:
    from .automation.workflow import export_workflow, workflow_to_json

    definition, code = _load_json_arg(args.file)
    if code is not None:
        return code
    if not isinstance(definition, Mapping):
        return _err(f"{args.file}: atteso un oggetto JSON con 'name' e 'steps'")
    exported = export_workflow(
        str(definition.get("name") or ""),
        definition.get("steps") or [],
        metadata=dict(definition.get("metadata") or {}),
    )
    text = workflow_to_json(exported)
    code = _write_output(args.output, text)
    return code if code is not None else 0


def cmd_workflow_schedule(args: Any) -> int:
    """Valida una pianificazione (cron + azione) senza persistere nulla:
    lo scheduler in memoria serve da controllo di validità."""

    from .automation.workflow import AutomationScheduler

    scheduler = AutomationScheduler()
    task = scheduler.add_task(args.name, args.cron, args.action)
    _emit(
        {
            "scheduled": _jsonable(task),
            "note": "Validazione in memoria: nessuna attività persistita "
            "né eseguita da questo comando.",
        }
    )
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_new_parser() -> argparse.ArgumentParser:
    parser = ItalianArgumentParser(
        prog="osintr",
        description="Sottocomandi GeoSintr: geospaziale, satellite, radio, "
        "movimenti, timeline, dataset, threat intel, social pubblico, "
        "media, grafi/correlazione, automazione. Tutti lavorano offline "
        "su dati locali (argomenti o file JSON).",
        epilog="""
ESEMPI D'USO:
  osintr geo parse "41.9028, 12.4964"
  osintr geo distance --from "41.9028, 12.4964" --to "45.4642, 9.19"
  osintr geo geojson --file punti.geojson
  osintr geo density --points punti.json --cell-size 0.5
  osintr geo map --points punti.json --format svg --output mappa.svg
  osintr satellite stats --file raster.json
  osintr satellite ndvi --file bande.json
  osintr radio cell --mcc 222 --mnc 1 --cid 12345 --lat 45.4642 --lon 9.19
  osintr radio triangulate --tower 222,1,1,45.4642,9.19,-70 --tower 222,1,2,45.4742,9.20,-90 \\
      --authorized --case-ref CASE-001 --provenance "dataset autorizzato"
  osintr movement reconstruct --file posizioni.json --authorized \\
      --case-ref CASE-001 --provenance "dataset autorizzato"
  osintr timeline build --file eventi.json --format text
  osintr dataset validate --file dati.json --schema schema.json
  osintr threat ioc 8.8.8.8 esempio.com
  osintr social analyze --file post.json
  osintr media image --file foto.jpg
  osintr graph build --file grafo.json
  osintr workflow validate --file workflow.json
  osintr export html pivot_esempio.json --output rete.html
  osintr export stix report.json --output caso.stix.json
  osintr case export CASO-001 --format html --output caso.html
""",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def _group(name: str, help_text: str):
        group = sub.add_parser(name, help=help_text)
        return group.add_subparsers(dest="subcmd", required=True)

    # --- geo ---
    geo = _group("geo", "coordinate, GeoJSON, densità, mappe")
    p = geo.add_parser("parse", help="parsa e valida una coordinata")
    p.add_argument("coordinate", help="'lat,lon' decimali o DMS, es. \"41.9028, 12.4964\"")
    p.set_defaults(fn=lambda a: _run(cmd_geo_parse, a))
    p = geo.add_parser("distance", help="distanza ortodromica tra due coordinate")
    p.add_argument("--from", dest="from_coord", required=True)
    p.add_argument("--to", dest="to_coord", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_geo_distance, a))
    p = geo.add_parser("bearing", help="rotta e distanza tra due coordinate")
    p.add_argument("--from", dest="from_coord", required=True)
    p.add_argument("--to", dest="to_coord", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_geo_bearing, a))
    p = geo.add_parser("geohash", help="codifica/decodifica geohash")
    p.add_argument("--coordinate", help="coordinata da codificare")
    p.add_argument("--decode", help="geohash da decodificare")
    p.add_argument("--precision", type=int, default=8)
    p.set_defaults(fn=lambda a: _run(cmd_geo_geohash, a))
    p = geo.add_parser("bbox", help="rettangolo di contenimento")
    p.add_argument("--points", metavar="FILE", help="file JSON con i punti")
    p.add_argument("--center", help="coordinata centrale")
    p.add_argument("--radius-km", type=float, help="raggio in km attorno a --center")
    p.set_defaults(fn=lambda a: _run(cmd_geo_bbox, a))
    p = geo.add_parser("geojson", help="valida un GeoJSON e ne riassume il contenuto")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_geo_geojson, a))
    p = geo.add_parser("density", help="densità dei punti per cella di griglia")
    p.add_argument("--points", required=True, metavar="FILE")
    p.add_argument("--cell-size", type=float, default=0.5)
    p.add_argument("--outliers", action="store_true", help="includi celle anomale")
    p.set_defaults(fn=lambda a: _run(cmd_geo_density, a))
    p = geo.add_parser("map", help="mappa SVG/HTML dei punti")
    p.add_argument("--points", required=True, metavar="FILE")
    p.add_argument("--format", choices=["svg", "html"], default="svg")
    p.add_argument("--title", default="Mappa")
    p.add_argument("--label", action="append", help="etichetta per punto (ripetibile)")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_geo_map, a))
    p = geo.add_parser("overpass", help="POI e infrastrutture OSM intorno a coordinate (senza chiave)")
    p.add_argument("--coordinate", required=True, help="'lat,lon' decimali, es. \"41.9028, 12.4964\"")
    p.add_argument("--radius-m", type=float, default=500.0, help="raggio in metri (default 500)")
    p.add_argument("--poi", default="amenity,shop,tourism,leisure", help="categorie OSM separate da virgola")
    p.set_defaults(fn=lambda a: _run(cmd_geo_overpass, a))
    p = geo.add_parser("mapillary", help="foto a livello strada intorno a coordinate (chiave gratuita MAPILLARY_API_KEY)")
    p.add_argument("--coordinate", required=True, help="'lat,lon' decimali, es. \"41.9028, 12.4964\"")
    p.add_argument("--radius-m", type=float, default=500.0, help="raggio in metri (default 500)")
    p.set_defaults(fn=lambda a: _run(cmd_geo_mapillary, a))
    p = geo.add_parser("flight", help="OpenSky: voli ADS-B pubblici per ICAO24 o area (senza chiave)")
    p.add_argument("--icao24", default=None, help="codice ICAO24 aeromobile, 6 hex (es. 4ca242)")
    p.add_argument("--bbox", default=None, help="lamin,lomin,lamax,lomax")
    p.add_argument("--callsign", default=None, help="filtro callsign entro --bbox (es. RYR55PV)")
    p.set_defaults(fn=lambda a: _run(cmd_geo_flight, a))
    p = geo.add_parser("vessel", help="AIS navi pubbliche (Open Waters) per MMSI, nome o area (senza chiave)")
    p.add_argument("--mmsi", default=None, help="MMSI nave, 9 cifre")
    p.add_argument("--name", default=None, help="prefisso del nome nave (es. MSC)")
    p.add_argument("--bbox", default=None, help="minlat,minlon,maxlat,maxlon (max 100 gradi quadrati)")
    p.set_defaults(fn=lambda a: _run(cmd_geo_vessel, a))
    p = geo.add_parser("stats", help="Eurostat/INE: indicatori di contesto per paese/regione (senza chiave)")
    p.add_argument("--geo", default="ES", help="paese ISO o regione NUTS (default ES)")
    p.add_argument("--ine-serie", default=None, help="codice serie INE Spagna invece di Eurostat (es. IPC206449)")
    p.set_defaults(fn=lambda a: _run(cmd_geo_stats, a))
    p = geo.add_parser("insar", help="InSAR EGMS/HyP3: deformazione suolo Sentinel-1 per coordinate (CSV EGMS locale; HyP3 Earthdata solo con flag)")
    p.add_argument("--coordinate", default=None, help="'lat,lon' decimali, es. \"38.2699,-0.7126\" (Elche)")
    p.add_argument("--lat", type=float, default=None)
    p.add_argument("--lon", type=float, default=None)
    p.add_argument("--radius-m", type=float, default=500.0, help="raggio punti EGMS in metri (default 500)")
    p.add_argument("--source", choices=["auto", "egms", "hyp3"], default="auto")
    p.add_argument("--egms-csv", default=None, metavar="FILE", help="CSV EGMS scaricato da Explorer/API da analizzare")
    p.add_argument("--hyp3-submit", action="store_true", help="invia job HyP3 INSAR_GAMMA (consuma crediti, serve Earthdata in ambiente)")
    p.add_argument("--granule", action="append", default=None, help="granulo Sentinel-1 SLC (ripetibile, ne servono 2 con --hyp3-submit)")
    p.add_argument("--hyp3-job", default=None, metavar="ID", help="stato di un job HyP3 esistente")
    p.add_argument("--format", choices=["testo", "json"], default="testo")
    p.set_defaults(fn=lambda a: _run(cmd_geo_insar, a))

    # --- satellite ---
    sat = _group("satellite", "statistiche raster, NDVI, change detection, report")
    p = sat.add_parser("stats", help="statistiche di un raster")
    p.add_argument("--file", required=True, help='JSON {"raster": [[...], ...]}')
    p.set_defaults(fn=lambda a: _run(cmd_sat_stats, a))
    p = sat.add_parser("ndvi", help="NDVI e analisi vegetazione da bande NIR/RED")
    p.add_argument("--file", required=True, help='JSON {"nir": [[...]], "red": [[...]]}')
    p.set_defaults(fn=lambda a: _run(cmd_sat_ndvi, a))
    p = sat.add_parser("change", help="change detection tra due raster")
    p.add_argument("--file", required=True, help='JSON {"before": [[...]], "after": [[...]]}')
    p.add_argument("--threshold", type=float, default=0.1)
    p.set_defaults(fn=lambda a: _run(cmd_sat_change, a))
    p = sat.add_parser("quality", help="qualità immagine (nuvole incluse nei metadati)")
    p.add_argument("--file", required=True, help='JSON {"raster": [[...], ...]}')
    p.add_argument("--metadata", metavar="FILE", help="JSON con metadati immagine")
    p.set_defaults(fn=lambda a: _run(cmd_sat_quality, a))
    p = sat.add_parser("report", help="report satellitare strutturato")
    p.add_argument("--title", required=True)
    p.add_argument("--area", required=True)
    p.add_argument("--images", metavar="FILE", help="JSON lista di immagini")
    p.add_argument("--finding", action="append", help="osservazione (ripetibile)")
    p.add_argument("--format", choices=["json", "markdown"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_sat_report, a))
    p = sat.add_parser("stac-search", help="scene Sentinel-2/Landsat per area e date (solo metadati, nessun raster)")
    p.add_argument("--bbox", required=True, help="minlon,minlat,maxlon,maxlat")
    p.add_argument("--start", required=True, help="data inizio AAAA-MM-GG")
    p.add_argument("--end", required=True, help="data fine AAAA-MM-GG")
    p.add_argument("--max-cloud", type=float, default=None, help="copertura nuvolosa massima %%")
    p.add_argument("--limit", type=int, default=10)
    p.set_defaults(fn=lambda a: _run(cmd_sat_stac_search, a))
    p = sat.add_parser("download", help="scarica un raster Sentinel-2 per area e date (Copernicus + STAC; rasterio opzionale)")
    p.add_argument("--bbox", required=True, help="minlon,minlat,maxlon,maxlat")
    p.add_argument("--start", required=True, help="data inizio AAAA-MM-GG")
    p.add_argument("--end", required=True, help="data fine AAAA-MM-GG")
    p.add_argument("--band", default="B04", help="banda da ritagliare (default B04)")
    p.add_argument("--max-cloud", type=float, default=None, help="copertura nuvolosa massima %%")
    p.add_argument("--out", required=True, help="cartella di output")
    p.add_argument("--full", action="store_true", help="scarica il prodotto completo Copernicus (richiede account gratuito: env COPERNICUS_USERNAME/PASSWORD)")
    p.set_defaults(fn=lambda a: _run(cmd_sat_download, a))

    # --- radio ---
    radio = _group("radio", "celle, Wi-Fi, triangolazione (autorizzata)")
    p = radio.add_parser("cell", help="valida una cella radio (MCC/MNC/CID...)")
    p.add_argument("--mcc", type=int, required=True)
    p.add_argument("--mnc", type=int, required=True)
    p.add_argument("--cid", type=int, required=True)
    p.add_argument("--lac", type=int, default=None)
    p.add_argument("--tac", type=int, default=None)
    p.add_argument("--lat", type=float, default=None)
    p.add_argument("--lon", type=float, default=None)
    p.add_argument("--radio", default=None, help="GSM, UMTS, LTE, NR, CDMA")
    p.add_argument("--source", default=None)
    p.set_defaults(fn=lambda a: _run(cmd_radio_cell, a))
    p = radio.add_parser("opencellid", help="OpenCelliD: cella MCC/MNC/LAC/CID o celle in area (chiave gratuita OPENCELLID_API_KEY)")
    p.add_argument("--mcc", type=int, default=None)
    p.add_argument("--mnc", type=int, default=None)
    p.add_argument("--lac", type=int, default=None)
    p.add_argument("--cid", type=int, default=None)
    p.add_argument("--bbox", default=None, help="minlat,minlon,maxlat,maxlon")
    p.set_defaults(fn=lambda a: _run(cmd_radio_opencellid, a))
    p = radio.add_parser("coverage", help="statistiche di copertura di un dataset celle")
    p.add_argument("--file", required=True, help="JSON lista di record cella")
    p.set_defaults(fn=lambda a: _run(cmd_radio_coverage, a))
    p = radio.add_parser("geojson", help="esporta le celle in GeoJSON")
    p.add_argument("--file", required=True)
    p.add_argument("--skip-invalid", action="store_true")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_radio_geojson, a))
    p = radio.add_parser("wifi", help="analisi di un dataset Wi-Fi pubblico")
    p.add_argument("--file", required=True, help="JSON lista di record Wi-Fi")
    p.set_defaults(fn=lambda a: _run(cmd_radio_wifi, a))
    p = radio.add_parser(
        "triangulate",
        help="stima di zona da osservazioni di celle (SOLO con autorizzazione)",
    )
    p.add_argument(
        "--tower", action="append", required=True,
        help="mcc,mnc,cid,lat,lon[,rssi][,ta] (ripetibile)",
    )
    _add_auth_args(p)
    p.set_defaults(fn=lambda a: _run(cmd_radio_triangulate, a))

    # --- movement ---
    mov = _group("movement", "ricostruzione movimenti (autorizzata)")
    p = mov.add_parser(
        "reconstruct",
        help="soste, tratti e gap da record di posizione (SOLO con autorizzazione)",
    )
    p.add_argument("--file", required=True, help="JSON lista di record di posizione")
    p.add_argument("--max-speed-kmh", type=float, default=None)
    _add_auth_args(p)
    p.set_defaults(fn=lambda a: _run(cmd_movement_reconstruct, a))
    p = mov.add_parser(
        "from-geotags",
        help="converte geotag (città + data/ora) in record di posizione",
    )
    p.add_argument("--file", required=True, help="JSON (lista) o CSV di geotag")
    p.add_argument("--output", required=True, help="file posizioni.json da creare")
    p.add_argument(
        "--geocoder",
        choices=["tabella", "nominatim"],
        default="tabella",
        help="tabella interna (offline, default) o nominatim (rete, solo su richiesta)",
    )
    p.add_argument(
        "--weather",
        action="store_true",
        help="aggiunge il contesto meteo Open-Meteo (senza chiave) a ogni record",
    )
    p.set_defaults(fn=lambda a: _run(cmd_movement_from_geotags, a))
    p = mov.add_parser(
        "crosscheck",
        help="verifica incrociata geotag vs fuso orario, lingua e paese",
    )
    p.add_argument("--file", required=True, help="JSON lista di eventi con geotag")
    p.set_defaults(fn=lambda a: _run(cmd_movement_crosscheck, a))

    # --- timeline ---
    tl = _group("timeline", "costruzione e analisi di timeline di eventi")
    p = tl.add_parser("build", help="costruisce la timeline da eventi JSON")
    p.add_argument("--file", required=True)
    p.add_argument("--format", choices=["json", "csv", "text", "markdown", "html"], default="json")
    p.add_argument("--title", default=None)
    p.add_argument("--dedup", action="store_true")
    p.add_argument("--window-seconds", type=float, default=0)
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_timeline_build, a))
    p = tl.add_parser("conflicts", help="conflitti temporali tra eventi")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_timeline_conflicts, a))
    p = tl.add_parser("intervals", help="intervalli e validazione temporale")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_timeline_intervals, a))
    p = tl.add_parser("from-report", help="timeline unificata da uno o più report di scansione JSON (solo date da evidenze)")
    p.add_argument("--file", required=True, action="append", metavar="FILE")
    p.add_argument("--format", choices=["json", "markdown"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_timeline_from_report, a))

    # --- dataset ---
    ds = _group("dataset", "validazione, statistiche, merge, export")
    p = ds.add_parser("validate", help="valida i record contro uno schema JSON")
    p.add_argument("--file", required=True)
    p.add_argument("--schema", required=True, metavar="FILE")
    p.set_defaults(fn=lambda a: _run(cmd_dataset_validate, a))
    p = ds.add_parser("stats", help="statistiche descrittive del dataset")
    p.add_argument("--file", required=True)
    p.add_argument("--fields", default="", help="campi numerici separati da virgola")
    p.set_defaults(fn=lambda a: _run(cmd_dataset_stats, a))
    p = ds.add_parser("dedup", help="rimuove duplicati sulle chiavi indicate")
    p.add_argument("--file", required=True)
    p.add_argument("--keys", required=True, help="chiavi separate da virgola")
    p.set_defaults(fn=lambda a: _run(cmd_dataset_dedup, a))
    p = ds.add_parser("merge", help="unisce due dataset su una chiave")
    p.add_argument("--left", required=True, metavar="FILE")
    p.add_argument("--right", required=True, metavar="FILE")
    p.add_argument("--key", required=True)
    p.add_argument("--strategy", choices=["left", "right"], default="left")
    p.set_defaults(fn=lambda a: _run(cmd_dataset_merge, a))
    p = ds.add_parser("anomalies", help="anomalie su un campo numerico")
    p.add_argument("--file", required=True)
    p.add_argument("--field", required=True)
    p.add_argument("--method", choices=["zscore", "iqr"], default="zscore")
    p.add_argument("--threshold", type=float, default=3.0)
    p.set_defaults(fn=lambda a: _run(cmd_dataset_anomalies, a))
    p = ds.add_parser("export", help="esporta il dataset in CSV/JSON/XML")
    p.add_argument("--file", required=True)
    p.add_argument("--format", choices=["csv", "json", "xml"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_dataset_export, a))

    # --- threat ---
    th = _group("threat", "IOC, phishing, brand abuse, wallet, report frode")
    p = th.add_parser("ioc", help="analizza uno o più indicatori di compromissione")
    p.add_argument("value", nargs="*", help="IP, dominio, hash o URL")
    p.add_argument("--file", metavar="FILE", help="JSON lista di IOC")
    p.set_defaults(fn=lambda a: _run(cmd_threat_ioc, a))
    p = th.add_parser("phishing", help="analisi phishing di un URL")
    p.add_argument("url")
    p.add_argument("--brand", default=None, help="marchio dichiarato")
    p.add_argument("--page-text-file", metavar="FILE", help="testo della pagina (locale)")
    p.set_defaults(fn=lambda a: _run(cmd_threat_phishing, a))
    p = th.add_parser("brand", help="abuso di marchio su un dominio")
    p.add_argument("domain")
    p.add_argument("--brands", required=True, help="marchi separati da virgola")
    p.set_defaults(fn=lambda a: _run(cmd_threat_brand, a))
    p = th.add_parser("wallet", help="valida un indirizzo crypto come indicatore")
    p.add_argument("address")
    p.set_defaults(fn=lambda a: _run(cmd_threat_wallet, a))
    p = th.add_parser("fraud-report", help="report frode da indicatori JSON")
    p.add_argument("--case-id", required=True)
    p.add_argument("--indicators", required=True, metavar="FILE")
    p.add_argument("--analyst", default=None)
    p.set_defaults(fn=lambda a: _run(cmd_threat_fraud_report, a))
    p = th.add_parser("abusech", help="abuse.ch: URLhaus + ThreatFox + MalwareBazaar (chiave gratuita ABUSECH_API_KEY)")
    p.add_argument("target", help="dominio, IP, URL o hash da controllare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_abusech, a))
    p = th.add_parser("securitytrails", help="SecurityTrails: sottodomini + storia DNS (chiave gratuita SECURITYTRAILS_API_KEY)")
    p.add_argument("domain", help="dominio da controllare")
    p.add_argument("--whois", action="store_true", help="WHOIS attuale invece della lookup combinata")
    p.add_argument("--whois-history", action="store_true", help="WHOIS storico invece della lookup combinata")
    p.set_defaults(fn=lambda a: _run(cmd_threat_securitytrails, a))
    p = th.add_parser("crtsh", help="crt.sh: sottodomini o certificati per nome di organizzazione (senza chiave)")
    p.add_argument("domain", nargs="?", default=None, help="dominio (sottodomini)")
    p.add_argument("--org", default=None, help="nome di organizzazione da cercare nei certificati")
    p.set_defaults(fn=lambda a: _run(cmd_threat_crtsh, a))
    p = th.add_parser("harvester", help="theHarvester: email e host di un dominio (strumento esterno)")
    p.add_argument("domain", help="dominio da analizzare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_harvester, a))
    p = th.add_parser("bitcoin", help="mempool.space: saldo e transazioni di un indirizzo BTC (senza chiave)")
    p.add_argument("address", help="indirizzo Bitcoin (legacy, P2SH o bech32 bc1...)")
    p.set_defaults(fn=lambda a: _run(cmd_threat_bitcoin, a))
    p = th.add_parser("gleif", help="GLEIF LEI: entita' legali mondiali per nome (senza chiave)")
    p.add_argument("name", help="ragione sociale da cercare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_gleif, a))
    p = th.add_parser("regulators", help="Registri ESMA/CONSOB: CASP autorizzati MiCA e entita' non conformi, per dominio o ragione sociale (senza chiave)")
    p.add_argument("query", help="dominio o ragione sociale da cercare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_regulators, a))
    p = th.add_parser("portugal", help="Registro societario portoghese per NIF 9 cifre (eInforma, senza chiave; non e' la certidao ufficiale)")
    p.add_argument("nif", help="NIF portoghese di 9 cifre (es. 512345678)")
    p.set_defaults(fn=lambda a: _run(cmd_threat_portugal, a))
    p = th.add_parser("icij", help="ICIJ Offshore Leaks: Panama/Pandora Papers per nome (senza chiave)")
    p.add_argument("name", help="nome di persona o societa' da cercare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_icij, a))
    p = th.add_parser("ripestat", help="RIPEstat: ASN, prefisso e contatto abuse di un IP (senza chiave)")
    p.add_argument("resource", help="IP o prefisso da controllare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_ripestat, a))
    p = th.add_parser("hackertarget", help="HackerTarget: reverse IP (default) o host search di un dominio (gratis, limiti giornalieri)")
    p.add_argument("target", help="IP per il reverse IP, dominio con --hosts")
    p.add_argument("--hosts", action="store_true", help="host search sul dominio invece del reverse IP")
    p.set_defaults(fn=lambda a: _run(cmd_threat_hackertarget, a))
    p = th.add_parser("breach", help="LeakCheck: in quali breach e' finita un'email (senza chiave)")
    p.add_argument("email", help="email da controllare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_breach, a))
    p = th.add_parser("hudsonrock", help="Hudson Rock: email/username/dominio nei log infostealer (senza chiave)")
    p.add_argument("target", help="email (default), username con --username, dominio con --domain")
    p.add_argument("--username", action="store_true", help="il target e' uno username")
    p.add_argument("--domain", action="store_true", help="il target e' un dominio (dipendenti infetti)")
    p.set_defaults(fn=lambda a: _run(cmd_threat_hudsonrock, a))
    p = th.add_parser("hunter", help="Hunter.io: email pubbliche di un dominio (chiave gratuita HUNTER_API_KEY)")
    p.add_argument("domain", help="dominio da controllare")
    p.set_defaults(fn=lambda a: _run(cmd_threat_hunter, a))
    p = th.add_parser("cve", help="CISA KEV + EPSS: la CVE e' sfruttata attivamente? (senza chiave)")
    p.add_argument("cve", help="CVE da controllare (es. CVE-2021-44228)")
    p.set_defaults(fn=lambda a: _run(cmd_threat_cve, a))
    p = th.add_parser("edgar", help="SEC EDGAR: societa' quotate USA per nome o CIK (senza chiave)")
    p.add_argument("name", nargs="?", default=None, help="ragione sociale da cercare")
    p.add_argument("--cik", default=None, help="CIK numerico: profilo e documenti recenti")
    p.set_defaults(fn=lambda a: _run(cmd_threat_edgar, a))

    # --- social ---
    soc = _group("social", "solo contenuti pubblici di brand/organizzazioni")
    p = soc.add_parser("analyze", help="analisi di post pubblici (file JSON)")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_social_analyze, a))
    p = soc.add_parser("impersonation", help="impersonificazione di un marchio")
    p.add_argument("--candidate", required=True, metavar="FILE", help="JSON profilo candidato")
    p.add_argument("--brand", required=True)
    p.add_argument("--handle", action="append", help="handle ufficiale (ripetibile)")
    p.add_argument("--domain", action="append", help="dominio ufficiale (ripetibile)")
    p.set_defaults(fn=lambda a: _run(cmd_social_impersonation, a))
    p = soc.add_parser("scam", help="indicatori di truffa di un profilo pubblico")
    p.add_argument("--profile", required=True, metavar="FILE", help="JSON profilo")
    p.set_defaults(fn=lambda a: _run(cmd_social_scam, a))
    p = soc.add_parser("maigret", help="Maigret: ricerca uno username su migliaia di siti (strumento esterno)")
    p.add_argument("username", help="username da cercare")
    p.add_argument("--top-sites", type=int, default=500, help="siti piu' rilevanti da controllare (default 500)")
    p.set_defaults(fn=lambda a: _run(cmd_social_maigret, a))
    p = soc.add_parser("sherlock", help="Sherlock: ricerca uno username su circa 400 siti (strumento esterno)")
    p.add_argument("username", help="username da cercare")
    p.set_defaults(fn=lambda a: _run(cmd_social_sherlock, a))
    p = soc.add_parser("arcticshift", help="Arctic Shift: post e commenti Reddit pubblici per username (senza chiave)")
    p.add_argument("username", help="username Reddit da cercare")
    p.set_defaults(fn=lambda a: _run(cmd_social_arcticshift, a))

    # --- media ---
    med = _group("media", "immagini, video/OCR, report multimediali")
    p = med.add_parser("image", help="hash, formato e integrità di un'immagine locale")
    p.add_argument("--file", required=True)
    p.add_argument("--metadata", metavar="FILE", help="JSON metadati per l'integrità")
    p.add_argument("--reverse-url", help="URL immagine: prepara la ricerca inversa (nessuna rete)")
    p.add_argument("--compare-hash", help="hash da confrontare con quello del file")
    p.set_defaults(fn=lambda a: _run(cmd_media_image, a))
    p = med.add_parser("exif", help="EXIF da un file immagine locale (GPS, data/ora, fotocamera)")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_media_exif, a))
    p = med.add_parser("pdf", help="metadati da un PDF locale (autore, date, producer; nessuna rete)")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_media_pdf, a))
    p = med.add_parser("video", help="metadati video e validazione OCR")
    p.add_argument("--metadata", required=True, metavar="FILE", help="JSON metadati video")
    p.add_argument("--ocr-text", default=None)
    p.add_argument("--ocr-engine", default="external")
    p.set_defaults(fn=lambda a: _run(cmd_media_video, a))
    p = med.add_parser("report", help="report multimediale da elementi JSON")
    p.add_argument("--title", required=True)
    p.add_argument("--items", required=True, metavar="FILE")
    p.add_argument("--summary", default=None)
    p.add_argument("--format", choices=["json", "markdown"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_media_report, a))
    p = med.add_parser("email", help="forensics file .eml locale: header, SPF/DKIM/DMARC, spoofing (nessuna rete, allegati mai aperti)")
    p.add_argument("--file", required=True)
    p.add_argument("--case-ref", help="registra l'analisi nel caso indicato")
    p.set_defaults(fn=lambda a: _run(cmd_media_email, a))
    p = med.add_parser("document", help="forensics documento locale PDF/Office/immagine: metadati, macro/JS, link esterni (mai eseguiti)")
    p.add_argument("--file", required=True)
    p.add_argument("--case-ref", help="registra l'analisi nel caso indicato")
    p.set_defaults(fn=lambda a: _run(cmd_media_document, a))

    # --- graph ---
    gr = _group("graph", "grafi di evidenze e correlazione")
    p = gr.add_parser("build", help="costruisce il grafo da nodi/archi JSON")
    p.add_argument("--file", required=True, help='JSON {"nodes": [...], "edges": [...]}')
    p.add_argument("--format", choices=["json", "csv"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_graph_build, a))
    p = gr.add_parser("metrics", help="metriche di rete del grafo")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_graph_metrics, a))
    p = gr.add_parser("clusters", help="cluster e contraddizioni nel grafo")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_graph_clusters, a))
    p = gr.add_parser("analyze", help="centralita', cluster, componenti e ponti con provenance/limiti (offline)")
    p.add_argument("--file", required=True); p.add_argument("--top", type=int, default=10); p.add_argument("--format", choices=["json","text"], default="text"); _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_graph_analyze, a))
    p = gr.add_parser("path", help="percorso prova piu' breve tra due nodi, anello debole dichiarato")
    p.add_argument("--file", required=True); p.add_argument("source"); p.add_argument("target"); p.add_argument("--max-hops", type=int)
    p.set_defaults(fn=lambda a: _run(cmd_graph_path, a))

    # --- workflow ---
    wf = _group("workflow", "validazione ed export di workflow di automazione")
    p = wf.add_parser("validate", help="valida una definizione di workflow JSON")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_workflow_validate, a))
    p = wf.add_parser("export", help="esporta la definizione normalizzata")
    p.add_argument("--file", required=True)
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_workflow_export, a))
    p = wf.add_parser("schedule", help="valida una pianificazione cron (in memoria)")
    p.add_argument("--name", required=True)
    p.add_argument("--cron", required=True, help="es. '0 8 * * *'")
    p.add_argument("--action", required=True)
    p.set_defaults(fn=lambda a: _run(cmd_workflow_schedule, a))

    # --- case (archivio casi locale, 0.11.0) ---
    cs = _group("case", "archivio casi locale SQLite (~/.osintr/cases.db)")
    p = cs.add_parser("list", help="elenca i casi registrati")
    p.add_argument("--status", help="filtra per stato: aperto|in-corso|in-attesa|chiuso|archiviato")
    p.set_defaults(fn=lambda a: _run(cmd_case_list, a))
    p = cs.add_parser("create", help="crea/aggiorna un caso con titolo e note")
    p.add_argument("ref")
    p.add_argument("--title")
    p.add_argument("--notes")
    p.add_argument("--status", help="aperto|in-corso|in-attesa|chiuso|archiviato")
    p.set_defaults(fn=lambda a: _run(cmd_case_create, a))
    p = cs.add_parser("note", help="aggiungi una nota utente datata al caso")
    p.add_argument("ref"); p.add_argument("text"); p.add_argument("--author"); p.add_argument("--target")
    p.set_defaults(fn=lambda a: _run(lambda x: cmd_case_note(x, "nota"), a))
    p = cs.add_parser("decide", help="registra una decisione utente con motivo")
    p.add_argument("ref"); p.add_argument("text"); p.add_argument("--motivo"); p.add_argument("--author"); p.add_argument("--target")
    p.set_defaults(fn=lambda a: _run(lambda x: cmd_case_note(x, "decisione"), a))
    p = cs.add_parser("status", help="imposta stato caso: aperto|in-corso|in-attesa|chiuso|archiviato")
    p.add_argument("ref"); p.add_argument("status")
    p.set_defaults(fn=lambda a: _run(cmd_case_status, a))
    p = cs.add_parser("show", help="dettaglio caso: target ed eventi")
    p.add_argument("ref")
    p.add_argument("--format", choices=["json", "markdown"], default="json")
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_case_show, a))
    p = cs.add_parser(
        "export",
        help="export caso: json/markdown con timeline, oppure grafo HTML/STIX/MISP/CSV/JSONL",
    )
    p.add_argument("ref")
    p.add_argument(
        "--format",
        choices=["json", "markdown", "html", "stix", "misp", "csv", "jsonl", "graphml"],
        default="json",
    )
    p.add_argument(
        "--tlp",
        choices=["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"],
        default="TLP:AMBER",
        help="marking TLP per STIX/MISP (default TLP:AMBER)",
    )
    p.add_argument(
        "--csv-section",
        choices=["entities", "findings", "correlations"],
        default="entities",
        help="sezione CSV (default entities)",
    )
    _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_case_export, a))

    p = cs.add_parser("compare", help="confronta scansioni stesso caso per target (prima/ultima e consecutive)")
    p.add_argument("ref"); p.add_argument("--format", choices=["json", "text"], default="text"); _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_case_compare, a))
    p = cs.add_parser("report", help="dossier caso completo offline HTML/PDF: verdetti, correlazioni, grafo, timeline, evidenze/hash, limiti")
    p.add_argument("ref"); p.add_argument("--html", metavar="FILE"); p.add_argument("--pdf", metavar="FILE"); p.add_argument("--analyst"); p.add_argument("--title"); p.add_argument("--lang", choices=["it","en"], default="it", help="lingua etichette report (dati sorgente invariati)")
    p.set_defaults(fn=lambda a: _run(cmd_case_report, a))

    # --- watch (diff manuale tra scansioni, 0.11.0) ---
    wt = _group("watch", "watch manuale: snapshot e diff tra scansioni")
    p = wt.add_parser("list", help="target con snapshot watch salvati")
    p.set_defaults(fn=lambda a: _run(cmd_watch_list, a))
    p = wt.add_parser("diff", help="confronta due report JSON dello stesso target")
    p.add_argument("old", metavar="VECCHIO_JSON")
    p.add_argument("new", metavar="NUOVO_JSON")
    p.add_argument("--format", choices=["json", "text"], default="json")
    p.set_defaults(fn=lambda a: _run(cmd_watch_diff, a))

    p = wt.add_parser("alerts", help="alert watch locali salvati (nessun invio automatico)")
    p.add_argument("--case-ref"); p.add_argument("--target"); p.add_argument("--unacknowledged", action="store_true"); p.add_argument("--limit", type=int)
    p.set_defaults(fn=lambda a: _run(cmd_watch_alerts, a))
    p = wt.add_parser("ack", help="segna alert watch come letti")
    p.add_argument("alert_id", nargs="?"); p.add_argument("--all", action="store_true"); p.add_argument("--case-ref"); p.add_argument("--target")
    p.set_defaults(fn=lambda a: _run(cmd_watch_ack, a))
    p = wt.add_parser("plan", help="piano watch schedulabile locale cron/launchd/iSH (nessuna installazione/invio automatico)")
    p.add_argument("targets", nargs="+"); p.add_argument("--case-ref"); p.add_argument("--interval", default="daily", help="hourly|daily|weekly oppure ore 1-168"); p.add_argument("--time", default="08:41"); p.add_argument("--weekday", type=int, default=1); p.add_argument("--platform", choices=["all","cron","launchd","ish"], default="all"); p.add_argument("--format", choices=["text","json"], default="text"); p.add_argument("--no-alerts", action="store_true"); _add_output_arg(p)
    p.set_defaults(fn=lambda a: _run(cmd_watch_plan, a))
    p = wt.add_parser("summary", help="riepilogo locale cambiamenti watch/alert")
    p.add_argument("--case-ref"); p.add_argument("--target"); p.add_argument("--unacknowledged", action="store_true"); p.add_argument("--format", choices=["text","json"], default="text")
    p.set_defaults(fn=lambda a: _run(cmd_watch_summary, a))

    cl = _group("crypto-labels", "dataset locale etichette crypto validato (fonti pubbliche dichiarate, nessun download automatico)")
    p = cl.add_parser("list", help="elenca dataset locale"); p.add_argument("--dataset"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="list")
    p = cl.add_parser("sources", help="fonti pubbliche dichiarate (conversione manuale)"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="sources")
    p = cl.add_parser("validate", help="valida file JSON/CSV schema v1"); p.add_argument("file"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="validate")
    p = cl.add_parser("import", help="importa/merge file locale validato"); p.add_argument("file"); p.add_argument("--dataset"); p.add_argument("--on-conflict", default="keep_higher_confidence"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="import")
    p = cl.add_parser("export", help="export dataset JSON/CSV"); p.add_argument("file"); p.add_argument("--dataset"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="export")
    p = cl.add_parser("update-url", help="update esplicito da URL HTTPS fidato (hash consigliato)"); p.add_argument("url"); p.add_argument("--dataset"); p.add_argument("--sha256"); p.add_argument("--on-conflict", default="keep_higher_confidence"); p.set_defaults(fn=lambda a: _run(cmd_crypto_labels, a), action="update-url")

    pl = _group("plugins", "plugin opt-in sicuri (default disabled, manifest/permissions/timeout)")
    for action, help_text in (("list","discovery plugin senza esecuzione"),("enable","abilita plugin esplicitamente"),("disable","disabilita plugin")):
        p = pl.add_parser(action, help=help_text)
        if action != "list": p.add_argument("name")
        p.add_argument("--plugin-dir", action="append", default=None)
        p.set_defaults(fn=lambda a: _run(cmd_plugins, a), action=action)


    rg = _group("registries", "registri societari paesi fonti ufficiali gratuite + regolatori (FR/NO/FI/CZ/PL/EE live, CH dormiente senza credenziali)")
    p=rg.add_parser("list",help="paesi/fonti/regolatori/limiti"); p.set_defaults(fn=lambda a:_run(cmd_registries,a),action="list")
    p=rg.add_parser("search",help="ricerca nome o identificativo in registro ufficiale"); p.add_argument("--country",required=True,help="FR|NO|FI|CZ|PL|EE|CH"); p.add_argument("query",nargs="?"); p.add_argument("--id",dest="identifier"); p.add_argument("--limit",type=int); p.add_argument("--register",choices=["P","S"],help="PL KRS: P imprese, S associazioni"); p.set_defaults(fn=lambda a:_run(cmd_registries,a),action="search")

    rd = _group("risk-datasets", "dataset locale frodi/sanzioni validato (fonti ufficiali dichiarate, nessun download automatico)")
    p=rd.add_parser("sources",help="fonti ufficiali OFAC/EU/UK/UN dichiarate"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="sources")
    p=rd.add_parser("list",help="elenca voci locali filtrate"); p.add_argument("--dataset"); p.add_argument("--category"); p.add_argument("--source"); p.add_argument("--query"); p.add_argument("--limit",type=int,default=50); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="list")
    p=rd.add_parser("validate",help="valida JSON/CSV schema v1"); p.add_argument("file"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="validate")
    p=rd.add_parser("import",help="importa/merge o replace file locale validato"); p.add_argument("file"); p.add_argument("--dataset"); p.add_argument("--replace",action="store_true"); p.add_argument("--on-conflict",default="keep_higher_confidence"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="import")
    p=rd.add_parser("export",help="export JSON/CSV"); p.add_argument("file"); p.add_argument("--dataset"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="export")
    p=rd.add_parser("update-url",help="update esplicito HTTPS fidato, hash consigliato"); p.add_argument("url"); p.add_argument("--dataset"); p.add_argument("--sha256"); p.add_argument("--replace",action="store_true"); p.add_argument("--on-conflict",default="keep_higher_confidence"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="update-url")
    p=rd.add_parser("check",help="matching prudente esatto/normalizzato/identificativo, mai fuzzy"); p.add_argument("name"); p.add_argument("--dataset"); p.add_argument("--id",dest="identifier",action="append",help="tipo=valore, ripetibile"); p.add_argument("--dob"); p.add_argument("--country"); p.add_argument("--entity-type"); p.set_defaults(fn=lambda a:_run(cmd_risk_datasets,a),action="check")

    dl = _group("doctor-live", "test live opt-in fonti: probe innocue, classificazione ok/degraded/blocked/auth/rate_limit, nessuna chiave in output")
    p=dl.add_parser("run",help="esegue probe live (rete vera, timeout brevi, concorrenza prudente)"); p.add_argument("--source",action="append",help="id fonte, ripetibile; default tutte"); p.add_argument("--timeout",type=float,default=4); p.add_argument("--workers",type=int,default=3); p.add_argument("--refresh",action="store_true"); p.add_argument("--include-paid",action="store_true",help="sonda anche pagati solo se chiave presente"); p.add_argument("--strict",action="store_true"); p.add_argument("--cache-path"); p.add_argument("--format",choices=["text","json"],default="text"); p.set_defaults(fn=lambda a:_run(cmd_doctor_live,a))
    p=dl.add_parser("list",help="catalogo fonti senza rete"); p.set_defaults(fn=lambda a:_run(cmd_doctor_live_list,a))


    fg=_group("forge","provenienza/citazioni, indipendenza fonti, versioni, ipotesi, sottotitoli, documenti, storico locale opt-in, caso verificato (offline)")
    p=fg.add_parser("citations",help="valida claim->fonte/linea/record/quote/hash da JSON"); p.add_argument("file"); p.add_argument("--base-dir"); p.add_argument("--require-quote",action="store_true"); p.add_argument("--require-hash",action="store_true"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="citations")
    p=fg.add_parser("independence",help="fonti indipendenti o stessa origine/near-duplicate"); p.add_argument("file"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="independence")
    p=fg.add_parser("compare",help="confronta versioni testo/HTML/CSV/JSON/report"); p.add_argument("old"); p.add_argument("new"); p.add_argument("--kind",default="auto",choices=["auto","text","html","csv","json","report_json"]); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="compare")
    p=fg.add_parser("hypotheses",help="valida e punteggia ipotesi alternative con prove pro/contro"); p.add_argument("file"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="hypotheses")
    p=fg.add_parser("contradictions",help="contraddizioni tra asserzioni strutturate"); p.add_argument("file"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="contradictions")
    p=fg.add_parser("subtitles",help="parse/cerca SRT/VTT locali con timestamp"); p.add_argument("file"); p.add_argument("query",nargs="?"); p.add_argument("--context",type=int,default=0); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="subtitles")
    p=fg.add_parser("document",help="hash/metadati testo documento locale, nessuna esecuzione"); p.add_argument("file"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="document")
    p=fg.add_parser("browser-history",help="export storico browser locale minimizzato, solo --opt-in"); p.add_argument("file"); p.add_argument("--opt-in",action="store_true"); p.add_argument("--include-titles",action="store_true"); p.add_argument("--include-urls",action="store_true"); p.add_argument("--include-query",action="store_true"); p.add_argument("--aggregate",action="store_true"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="browser-history")
    p=fg.add_parser("case-export",help="zip caso con manifest SHA256"); p.add_argument("source"); p.add_argument("output"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="case-export")
    p=fg.add_parser("case-verify",help="verifica zip caso senza estrarre"); p.add_argument("archive"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="case-verify")
    p=fg.add_parser("case-import",help="importa zip caso verificato, anti traversal/zip-bomb"); p.add_argument("archive"); p.add_argument("destination"); p.add_argument("--overwrite",action="store_true"); p.set_defaults(fn=lambda a:_run(cmd_forge,a),action="case-import")

    idg=_group("identity","pivot handle/email, ghost control, doppia sonda wildcard, provider senza chiavi selezionabili")
    p=idg.add_parser("pivots",help="review risultati username/email: found vs unavailable/rate_limit, candidati pivot"); p.add_argument("file"); p.add_argument("--seed"); p.add_argument("--seed-kind"); p.add_argument("--limit",type=int,default=50); p.set_defaults(fn=lambda a:_run(cmd_identity,a),action="pivots")
    p=idg.add_parser("ghost",help="identita fantasma impossibile deterministica per controllo falsi positivi"); p.add_argument("--seed",required=True); p.add_argument("--kind",default="username",choices=["username","email"]); p.set_defaults(fn=lambda a:_run(cmd_identity,a),action="ghost")
    p=idg.add_parser("ghost-control",help="sottrae falsi positivi usando risultati ghost"); p.add_argument("real"); p.add_argument("ghost"); p.add_argument("--seed"); p.add_argument("--real-seed"); p.add_argument("--kind",default="username",choices=["username","email"]); p.set_defaults(fn=lambda a:_run(cmd_identity,a),action="ghost-control")
    p=idg.add_parser("wildcard",help="doppia sonda DNS wildcard via DoH, timeout duro per sonda, nessuna enumerazione"); p.add_argument("domain"); p.add_argument("--seed",default="osintr"); p.add_argument("--timeout",type=float,default=4,help="timeout duro in secondi per ciascuna sonda (default 4)"); p.set_defaults(fn=lambda a:_run(cmd_identity,a),action="wildcard")
    p=idg.add_parser("providers",help="provider autonomi senza chiavi selezionabili per target/preset"); p.add_argument("--target"); p.add_argument("--target-type"); p.add_argument("--preset"); p.add_argument("--max",type=int,default=12); p.add_argument("--only",action="append"); p.add_argument("--exclude",action="append"); p.add_argument("--no-optional-key",action="store_true"); p.add_argument("--no-local-tools",action="store_true"); p.set_defaults(fn=lambda a:_run(cmd_identity,a),action="providers")

    bk = _group(
        "backup",
        "backup/ripristino config+casi: chiavi mai in chiaro, cifrate solo con passphrase",
    )
    p = bk.add_parser("create", help="crea backup config pubblica+casi; --include-secrets cifra le chiavi con passphrase")
    p.add_argument("output", nargs="?", help="file ZIP (default osintr-backup-<data>.zip)")
    p.add_argument("--include-secrets", action="store_true", help="includi chiavi API cifrate (passphrase prompt/env, mai argomento)")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("--config-dir", help="cartella config sorgente (default ~/.osintr)")
    p.add_argument("--cases-db", help="archivio casi sorgente (default ~/.osintr/cases.db)")
    p.set_defaults(fn=lambda a: _run(cmd_backup, a), action="create")
    p = bk.add_parser("verify", help="verifica manifest/hash/config/casi senza ripristinare")
    p.add_argument("archive")
    p.add_argument("--check-secrets", action="store_true", help="decifra in memoria per verificare passphrase (nessun valore stampato)")
    p.set_defaults(fn=lambda a: _run(cmd_backup, a), action="verify")
    p = bk.add_parser("restore", help="ripristina dopo validazione; --overwrite crea copie di sicurezza")
    p.add_argument("archive")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("--config-dir", help="cartella config destinazione (default ~/.osintr)")
    p.add_argument("--cases-db", help="archivio casi destinazione (default ~/.osintr/cases.db)")
    p.set_defaults(fn=lambda a: _run(cmd_backup, a), action="restore")

    # --- export grafo/interoperabili da file salvati (0.12.0) ---
    ex = _group(
        "export",
        "grafo HTML e export STIX/MISP/CSV/JSON/JSONL/GraphML da report/pivot/caso (offline)",
    )
    for fmt, help_text in (
        ("html", "report HTML interattivo locale, file unico offline con grafo"),
        ("stix", "bundle STIX 2.1 (identity, observed-data, indicator, relationship, report)"),
        ("misp", "evento MISP JSON con attributi tipizzati e tag TLP/verdetto"),
        ("csv", "CSV entita' (o finding/correlazioni con --csv-section)"),
        ("json", "JSON modello grafo versionato (nodi/archi/finding/timeline)"),
        ("jsonl", "JSONL timeline/finding/entita', una riga per record"),
        ("graphml", "GraphML nodi/archi per Gephi/yEd"),
    ):
        p = ex.add_parser(fmt, help=help_text)
        p.add_argument(
            "files",
            nargs="*",
            metavar="JSON",
            help="report/pivot/caso JSON salvati (piu' report = rete con correlazioni)",
        )
        p.add_argument("--case", metavar="REF", help="esporta un caso locale invece dei file")
        p.add_argument("--case-ref", help="riferimento pratica da dichiarare nell'export")
        p.add_argument("--analyst", help="nome dell'analista da dichiarare nell'export")
        p.add_argument("--title", help="titolo del rapporto")
        p.add_argument(
            "--tlp",
            choices=["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"],
            default="TLP:AMBER",
            help="marking TLP per STIX/MISP (default TLP:AMBER)",
        )
        p.add_argument(
            "--csv-section",
            choices=["entities", "findings", "correlations"],
            default="entities",
            help="sezione CSV (default entities)",
        )
        _add_output_arg(p)
        p.set_defaults(fn=lambda a, _fmt=fmt: _run(lambda x: cmd_export(x, _fmt), a))

    return parser


def main_new(argv: Sequence[str] | None = None) -> int:
    """Entry point dei nuovi sottocomandi. Ritorna il codice di uscita."""
    args = build_new_parser().parse_args(list(argv) if argv is not None else None)
    return args.fn(args)
