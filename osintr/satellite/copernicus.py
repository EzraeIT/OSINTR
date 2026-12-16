"""Copernicus Data Space (Sentinel-2) per OSINTR/GeoSintr.

Account gratuito su dataspace.copernicus.eu. Tre funzioni:

- ricerca prodotti Sentinel-2 per area e date (catalogo OData, SENZA
  chiave: verificabile live);
- download del prodotto completo (ZIP) — richiede le credenziali
  dell'account gratuito (variabili d'ambiente COPERNICUS_USERNAME e
  COPERNICUS_PASSWORD, MAI scritte in config.json ne' nei report: il
  token OAuth2 viene chiesto all'identity provider CDSE e usato solo
  per quel download). Il download scrive su disco a blocchi: un
  prodotto Sentinel-2 puo' superare 1 GB e non viene mai caricato in
  memoria. Senza credenziali il comando salva solo i metadati del
  prodotto e spiega come creare l'account;
- ritaglio raster di una singola banda (COG) sulla bbox richiesta —
  richiede rasterio/GDAL installati (``pip install rasterio``): GDAL
  legge via HTTP solo la finestra richiesta, senza scaricare il file
  intero. Senza rasterio: avviso in italiano e solo metadati STAC
  (degrado gentile, come da specifica).

Limiti onesti: la ricerca Copernicus e' senza chiave ma lenta; il
download completo richiede l'account gratuito; il ritaglio raster
richiede rasterio/GDAL e un link COG (da STAC/Planetary Computer).
"""

from __future__ import annotations

import http.client
import os
import ssl
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ..sources._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
)
from ..sources.http_client import (
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _public_ip,
    _resolve_public,
    _url_parts,
    is_proxy_allowed_host,
)

SOURCE_ID = "copernicus"
CATALOGUE_API = "https://catalogue.dataspace.copernicus.eu/odata/v1/Products"
IDENTITY_TOKEN_URL = (
    "https://identity.dataspace.copernicus.eu/auth/realms/CDSE/"
    "protocol/openid-connect/token"
)

# Host ammessi per il download (mai un host fornito dall'utente): il
# catalogo OData e lo storage oggetti CDSE verso cui puo' reindirizzare.
DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {
        "catalogue.dataspace.copernicus.eu",
        "eodata.dataspace.copernicus.eu",
        "zipper.dataspace.copernicus.eu",
    }
)

CHUNK_BYTES = 1 << 16
MAX_REDIRECTS = 5

CREDENTIALS_HELP = (
    "Download Copernicus non eseguito: servono le credenziali "
    "dell'account gratuito Copernicus Data Space (dataspace.copernicus.eu). "
    "Imposta le variabili d'ambiente COPERNICUS_USERNAME e "
    "COPERNICUS_PASSWORD prima di lanciare il comando; i metadati del "
    "prodotto sono stati salvati comunque."
)

RASTERIO_HELP = (
    "rasterio/GDAL non installato: il ritaglio raster non puo' essere "
    "eseguito (installa con: pip install rasterio). Sono stati salvati "
    "solo i metadati STAC esistenti."
)


def _polygon_wkt(bbox: tuple[float, float, float, float]) -> str:
    minlon, minlat, maxlon, maxlat = bbox
    ring = (
        f"{minlon} {minlat},{maxlon} {minlat},{maxlon} {maxlat},"
        f"{minlon} {maxlat},{minlon} {minlat}"
    )
    return f"POLYGON(({ring}))"


def _cloud_cover(attributes: Any) -> float | None:
    if not isinstance(attributes, list):
        return None
    for attr in attributes:
        if isinstance(attr, Mapping) and attr.get("Name") == "cloudCover":
            try:
                return float(attr.get("Value"))
            except (TypeError, ValueError):
                return None
    return None


@dataclass
class CopernicusConfig:
    """Credenziali CDSE (da env, mai da config.json)."""

    username: str | None = None
    password: str | None = None


@dataclass
class CopernicusSource:
    """Client Copernicus Data Space dietro il port HTTP iniettato."""

    http: HttpClient
    config: CopernicusConfig = field(default_factory=CopernicusConfig)

    # -- ricerca (senza chiave) ------------------------------------------
    def search_products(
        self,
        bbox: tuple[float, float, float, float],
        start_date: str,
        end_date: str,
        limit: int = 10,
    ) -> SourceResult[dict[str, Any]]:
        """Prodotti Sentinel-2 per area e date (solo metadati)."""
        if len(bbox) != 4:
            return error_result(SOURCE_ID, "bbox non valida (4 coordinate)")
        wkt = _polygon_wkt(bbox)
        filt = (
            "Collection/Name eq 'SENTINEL-2' and "
            f"ContentDate/Start gt {start_date}T00:00:00.000Z and "
            f"ContentDate/Start lt {end_date}T23:59:59.999Z and "
            f"OData.CSC.Intersects(area=geography'SRID=4326;{wkt}')"
        )
        response = get_response(
            self.http,
            CATALOGUE_API,
            params={
                "$filter": filt,
                "$top": max(1, min(limit, 50)),
                "$orderby": "ContentDate/Start desc",
                "$expand": "Attributes",
                "$select": "Id,Name,ContentDate,ContentLength,Attributes",
            },
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        if not isinstance(payload, Mapping):
            return error_result(SOURCE_ID, "risposta Copernicus non valida")
        products: list[dict[str, Any]] = []
        for item in payload.get("value") or []:
            if not isinstance(item, Mapping):
                continue
            pid = item.get("Id")
            products.append(
                {
                    "id": pid,
                    "name": item.get("Name"),
                    "content_date": item.get("ContentDate"),
                    "size_bytes": item.get("ContentLength"),
                    "cloud_cover_pct": _cloud_cover(item.get("Attributes")),
                    "download_url": (
                        f"{CATALOGUE_API}({pid})/$value" if pid else None
                    ),
                }
            )
        return ok_result(
            SOURCE_ID,
            {
                "products": products,
                "count": len(products),
                "bbox": list(bbox),
                "start_date": start_date,
                "end_date": end_date,
                "_note": (
                    "Solo metadati del catalogo: il download del prodotto "
                    "richiede l'account gratuito Copernicus."
                ),
            },
            raw=payload,
        )

    # -- token (credenziali da env) ----------------------------------------
    def get_access_token(self) -> tuple[str | None, str | None]:
        """(token, errore): token OAuth2 CDSE o None + messaggio italiano."""
        username = self.config.username or os.environ.get("COPERNICUS_USERNAME")
        password = self.config.password or os.environ.get("COPERNICUS_PASSWORD")
        if not username or not password:
            return None, CREDENTIALS_HELP
        body = urllib.parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "cdse-public",
                "username": username,
                "password": password,
            }
        ).encode("utf-8")
        response = post_bytes(
            self.http,
            IDENTITY_TOKEN_URL,
            body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return None, failure.status.error or "autenticazione Copernicus fallita"
        try:
            payload = parse_json(response)
        except ValueError as exc:
            return None, str(exc)
        token = payload.get("access_token") if isinstance(payload, Mapping) else None
        if not token:
            return None, "Copernicus: credenziali rifiutate (token non ricevuto)"
        return str(token), None

    # -- download prodotto completo (streaming su disco) ---------------------
    def download_product(
        self, product_id: str, out_path: str, token: str
    ) -> SourceResult[dict[str, Any]]:
        """Scarica il prodotto ZIP su disco a blocchi (mai in memoria)."""
        product_id = (product_id or "").strip()
        if not product_id:
            return error_result(SOURCE_ID, "id prodotto non valido")
        url = f"{CATALOGUE_API}({product_id})/$value"
        try:
            total = _stream_download(
                url,
                out_path,
                self.http,
                headers={"Authorization": f"Bearer {token}"},
            )
        except _DownloadError as exc:
            return error_result(SOURCE_ID, str(exc))
        return ok_result(
            SOURCE_ID,
            {
                "product_id": product_id,
                "path": out_path,
                "size_bytes": total,
            },
        )


class _DownloadError(ValueError):
    """Errore di download con messaggio gia' in italiano."""


def _stream_download(
    url: str,
    out_path: str,
    http: HttpClient,
    headers: Mapping[str, str] | None = None,
) -> int:
    """GET con scrittura a blocchi su disco (redirect fino a 5 hop).

    Stesse garanzie del client HTTP del progetto: host vincolato a
    DOWNLOAD_HOSTS (mai un host fornito dall'utente); con proxy opt-in
    attivo passa dal proxy (CONNECT), altrimenti risoluzione DNS con
    validazione dell'IP pubblico (guardia anti-SSRF).
    """
    current = url
    total = 0
    for _hop in range(MAX_REDIRECTS + 1):
        parsed, host, port = _url_parts(current)
        if parsed.scheme != "https":
            raise _DownloadError("download interrotto: redirect non HTTPS rifiutato")
        if host.lower() not in DOWNLOAD_HOSTS:
            raise _DownloadError(
                f"download interrotto: redirect verso host non consentito ({host})"
            )
        connection = _open_connection(current, parsed, host, port, http)
        try:
            path = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, "")
            )
            req_headers = {"User-Agent": "osintr/1.0"}
            req_headers.update(headers or {})
            if host.lower() != urllib.parse.urlsplit(url).hostname:
                req_headers = {k: v for k, v in req_headers.items() if k.lower() not in {"authorization", "cookie", "x-api-key", "api-key"}}
            if getattr(http, "proxy_enabled", False) and is_proxy_allowed_host(host):
                # Via proxy: la request-target e' il percorso (tunnel CONNECT).
                connection.request("GET", path, headers=req_headers)
            else:
                connection.request("GET", path, headers=req_headers)
            response = connection.getresponse()
            status = response.status
            location = response.getheader("Location")
            if status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                response.close()
                continue
            if not 200 <= status < 300:
                raise _DownloadError(
                    f"download Copernicus fallito (HTTP {status})"
                )
            with open(out_path, "wb") as handle:
                while True:
                    chunk = response.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    handle.write(chunk)
                    total += len(chunk)
            return total
        finally:
            try:
                connection.close()
            except Exception:
                pass
    raise _DownloadError("download interrotto: troppi redirect")


def _open_connection(url: str, parsed: Any, host: str, port: int, http: HttpClient):
    """Connessione verso un host di DOWNLOAD_HOSTS (proxy o IP validato)."""
    timeout = float(getattr(http, "timeout", 30) or 30)
    proxy_host = getattr(http, "_proxy_host", None)
    proxy_port = getattr(http, "_proxy_port", None)
    if getattr(http, "proxy_enabled", False) and is_proxy_allowed_host(host):
        if parsed.scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                proxy_host,
                proxy_port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
            connection.set_tunnel(host, port)
        else:
            connection = http.client.HTTPConnection(
                proxy_host, proxy_port, timeout=timeout
            )
        return connection
    # Diretto: risoluzione con validazione IP pubblico (anti-SSRF).
    try:
        addresses = _resolve_public(host, port)
    except Exception as exc:  # noqa: BLE001 - DNS non verificabile
        raise _DownloadError(
            "download Copernicus non riuscito: il DNS non risolve "
            f"{host} in un indirizzo pubblico verificabile ({exc}). "
            "Riprova con il proxy opt-in (OSINTR_HTTP_PROXY)."
        ) from exc
    last_error: Exception | None = None
    for _family, ip in addresses:
        try:
            _public_ip(ip)
            context = ssl.create_default_context()
            if parsed.scheme == "https":
                return _PinnedHTTPSConnection(host, port, ip, timeout, context)
            return _PinnedHTTPConnection(host, port, ip, timeout)
        except Exception as exc:  # noqa: BLE001 - prova l'IP successivo
            last_error = exc
            continue
    raise _DownloadError(
        f"download Copernicus non riuscito: connessione a {host} fallita"
        + (f" ({last_error})" if last_error else "")
    )


# ---------------------------------------------------------------------------
# Ritaglio raster (rasterio/GDAL, opzionale)
# ---------------------------------------------------------------------------


def raster_crop(
    cog_url: str,
    bbox_lonlat: tuple[float, float, float, float],
    out_path: str,
) -> dict[str, Any]:
    """Ritaglia una banda COG remota sulla bbox (lon/lat) e la salva.

    Richiede rasterio/GDAL: GDAL legge via HTTP solo la finestra
    richiesta, senza scaricare il file intero. Senza rasterio restituisce
    ``{"ok": False, "reason": RASTERIO_HELP}`` (degrado gentile).
    Solo URL https remoti: mai file locali o schemi GDAL arbitrari.
    """
    parsed = urllib.parse.urlparse(str(cog_url or ""))
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host or host == "localhost" \
            or host.endswith(".local"):
        return {
            "ok": False,
            "reason": "URL COG rifiutato: serve un URL https remoto esplicito",
            "path": None,
            "stats": None,
        }
    try:
        import rasterio  # type: ignore[import-not-found]
        from rasterio.windows import from_bounds, transform  # type: ignore[import-not-found]
        from rasterio.warp import transform_bounds  # type: ignore[import-not-found]
    except ImportError:
        return {"ok": False, "reason": RASTERIO_HELP, "path": None, "stats": None}
    try:
        with rasterio.open(cog_url) as src:
            left, bottom, right, top = transform_bounds(
                "EPSG:4326", src.crs, *bbox_lonlat, densify_pts=21
            )
            window = from_bounds(left, bottom, right, top, src.transform)
            if window.width <= 0 or window.height <= 0:
                return {
                    "ok": False,
                    "reason": "la bbox richiesta non interseca il raster",
                    "path": None,
                    "stats": None,
                }
            data = src.read(window=window)
            profile = dict(src.profile)
            profile.update(
                width=int(window.width),
                height=int(window.height),
                transform=transform(window, src.transform),
            )
            with rasterio.open(out_path, "w", **profile) as dst:
                dst.write(data)
            stats = {
                "bands": int(data.shape[0]),
                "width": int(data.shape[2]),
                "height": int(data.shape[1]),
                "crs": str(src.crs),
                "mean": [float(v) for v in data.mean(axis=(1, 2))],
            }
        return {"ok": True, "reason": "", "path": out_path, "stats": stats}
    except Exception as exc:  # noqa: BLE001 - errore GDAL/rete leggibile
        return {
            "ok": False,
            "reason": f"ritaglio raster fallito: {exc}",
            "path": None,
            "stats": None,
        }


def copernicus_search(
    bbox: tuple[float, float, float, float],
    start_date: str,
    end_date: str,
    http: HttpClient,
    limit: int = 10,
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: ricerca prodotti Sentinel-2 (senza chiave)."""
    return CopernicusSource(http).search_products(bbox, start_date, end_date, limit)


__all__ = [
    "CREDENTIALS_HELP",
    "CopernicusConfig",
    "CopernicusSource",
    "RASTERIO_HELP",
    "copernicus_search",
    "raster_crop",
]
