"""Export di mappe statiche e gestione metadati di tile.

L'export HTML è statico e autocontenuto: punti disegnati su una griglia
SVG con JavaScript inline, senza dipendenze esterne (nessun CDN, nessun
Leaflet, nessuna richiesta di rete). Il tile manager gestisce solo
metadati e validazione di URL: non scarica tile e non aggira i termini
di servizio dei fornitori.

Limiti: analisi di territorio e dataset pubblici, NON sorveglianza,
NON ricostruzione dei movimenti di persone, NON localizzazione di persone.
"""

from __future__ import annotations

import html
import math
import re
from dataclasses import dataclass, field

from .coordinates import BoundingBox, Coordinate, bounding_box

_MAX_TILE_ZOOM = 19
_TILE_URL_RE = re.compile(r"^https://[A-Za-z0-9._\-/:?=&%]+$")


@dataclass(frozen=True)
class MapPoint:
    """Punto da disegnare su una mappa statica."""

    coordinate: Coordinate
    label: str = ""
    color: str = "#2563eb"

    def __post_init__(self) -> None:
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", self.color):
            raise ValueError(f"colore non valido (atteso #RRGGBB): {self.color!r}")


def _project(points: list[Coordinate], width: int, height: int,
             padding: int = 40) -> tuple[list[tuple[float, float]], BoundingBox]:
    box = bounding_box(points)
    span_lon = max(box.max_longitude - box.min_longitude, 1e-9)
    span_lat = max(box.max_latitude - box.min_latitude, 1e-9)
    scale = min((width - 2 * padding) / span_lon, (height - 2 * padding) / span_lat)
    projected: list[tuple[float, float]] = []
    for point in points:
        x = padding + (point.longitude - box.min_longitude) * scale
        # In SVG y cresce verso il basso: latitudine alta in alto.
        y = padding + (box.max_latitude - point.latitude) * scale
        projected.append((x, y))
    return projected, box


def render_svg_map(points: list[MapPoint], *, width: int = 800, height: int = 600,
                   title: str = "Mappa") -> str:
    """Restituisce un SVG statico con i punti proiettati su una griglia."""
    if not points:
        raise ValueError("nessun punto da disegnare")
    if width <= 0 or height <= 0:
        raise ValueError("width/height devono essere positivi")
    coords = [p.coordinate for p in points]
    projected, box = _project(coords, width, height)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}">',
        f'<rect width="{width}" height="{height}" fill="#eef2f7"/>',
        f'<text x="16" y="28" font-family="sans-serif" font-size="18">{html.escape(title)}</text>',
    ]
    for x in range(0, width + 1, 100):
        parts.append(f'<line x1="{x}" y1="0" x2="{x}" y2="{height}" stroke="#d0d7e3" stroke-width="1"/>')
    for y in range(0, height + 1, 100):
        parts.append(f'<line x1="0" y1="{y}" x2="{width}" y2="{y}" stroke="#d0d7e3" stroke-width="1"/>')
    for point, (x, y) in zip(points, projected):
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="6" fill="{point.color}" stroke="#ffffff" stroke-width="1.5"/>'
        )
        if point.label:
            parts.append(
                f'<text x="{x + 9:.1f}" y="{y + 4:.1f}" font-family="sans-serif" font-size="12">'
                f"{html.escape(point.label)}</text>"
            )
    parts.append(
        f'<text x="16" y="{height - 12}" font-family="sans-serif" font-size="11" fill="#475569">'
        f"Lat {box.min_latitude:.4f}–{box.max_latitude:.4f}, Lon {box.min_longitude:.4f}–{box.max_longitude:.4f}"
        "</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def export_html_map(points: list[MapPoint], *, title: str = "Mappa",
                    width: int = 800, height: int = 600) -> str:
    """Genera una pagina HTML statica e autocontenuta con la mappa SVG.

    Nessuna dipendenza esterna: niente CDN, niente Leaflet, niente
    richieste di rete. Include solo JavaScript inline per mostrare le
    coordinate del punto selezionato.
    """
    if not points:
        raise ValueError("nessun punto da disegnare")
    svg = render_svg_map(points, width=width, height=height, title=title)
    rows = "\n".join(
        f'<li data-lat="{p.coordinate.latitude}" data-lon="{p.coordinate.longitude}">'
        f"{html.escape(p.label or 'punto')} — {p.coordinate.latitude:.5f}, {p.coordinate.longitude:.5f}</li>"
        for p in points
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"it\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{html.escape(title)}</title>\n"
        "<style>body{font-family:sans-serif;margin:16px}ul{line-height:1.6}</style>\n"
        "</head>\n<body>\n"
        f"<h1>{html.escape(title)}</h1>\n{svg}\n"
        "<h2>Punti</h2>\n<ul>\n" + rows + "\n</ul>\n"
        "<p id=\"detail\">Seleziona un punto per vederne le coordinate.</p>\n"
        "<script>\n"
        "document.querySelectorAll('li').forEach(function (li) {\n"
        "  li.addEventListener('click', function () {\n"
        "    document.getElementById('detail').textContent =\n"
        "      'Punto selezionato: ' + li.dataset.lat + ', ' + li.dataset.lon;\n"
        "  });\n"
        "});\n</script>\n</body>\n</html>\n"
    )


def export_static_map(points: list[MapPoint], *, title: str = "Mappa",
                      width: int = 800, height: int = 600) -> str:
    """Alias di export_html_map: export statico autocontenuto."""
    return export_html_map(points, title=title, width=width, height=height)


# --- Tile manager (solo metadati, nessun download) -----------------------------


@dataclass(frozen=True)
class TileRef:
    """Riferimento a una tile di mappa (zoom, colonna x, riga y)."""

    zoom: int
    x: int
    y: int

    def __post_init__(self) -> None:
        if not 0 <= self.zoom <= _MAX_TILE_ZOOM:
            raise ValueError(f"zoom fuori intervallo 0..{_MAX_TILE_ZOOM}: {self.zoom}")
        limit = 2 ** self.zoom
        if not 0 <= self.x < limit:
            raise ValueError(f"x fuori intervallo per zoom {self.zoom}: {self.x}")
        if not 0 <= self.y < limit:
            raise ValueError(f"y fuori intervallo per zoom {self.zoom}: {self.y}")

    def to_dict(self) -> dict[str, int]:
        return {"zoom": self.zoom, "x": self.x, "y": self.y}


def validate_tile_url(url: str) -> bool:
    """Valida la forma di un URL di tile: solo HTTPS, senza credenziali.

    Non scarica nulla e non verifica che la tile esista: controlla solo
    che l'URL sia ben formato e non contenga userinfo o schemi insicuri.
    """
    if not isinstance(url, str) or not url.startswith("https://"):
        return False
    if "@" in url.split("://", 1)[1].split("/", 1)[0]:
        return False
    return bool(_TILE_URL_RE.fullmatch(url))


def tile_url(template: str, tile: TileRef) -> str:
    """Costruisce l'URL di una tile da un template ``{z}/{x}/{y}``.

    Il template deve essere HTTPS e contenere i segnaposto {z}, {x}, {y}.
    """
    if not validate_tile_url(template.replace("{z}", "0").replace("{x}", "0").replace("{y}", "0")):
        raise ValueError(f"template URL tile non valido: {template!r}")
    if "{z}" not in template or "{x}" not in template or "{y}" not in template:
        raise ValueError("il template deve contenere {z}, {x} e {y}")
    return template.replace("{z}", str(tile.zoom)).replace("{x}", str(tile.x)).replace("{y}", str(tile.y))


def tile_for_coordinate(point: Coordinate, zoom: int) -> TileRef:
    """Tile (schema slippy map) che contiene la coordinata allo zoom dato."""
    if not 0 <= zoom <= _MAX_TILE_ZOOM:
        raise ValueError(f"zoom fuori intervallo 0..{_MAX_TILE_ZOOM}: {zoom}")
    n = 2.0 ** zoom
    x = int((point.longitude + 180.0) / 360.0 * n)
    lat_rad = math.radians(point.latitude)
    y = int((1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * n)
    return TileRef(zoom, max(0, min(int(n) - 1, x)), max(0, min(int(n) - 1, y)))


@dataclass
class TileCache:
    """Cache locale controllata di metadati di tile (solo metadati, mai immagini).

    Non scarica tile: memorizza al massimo ``max_entries`` record di
    metadati (URL validato + etichetta), con eviction FIFO.
    """

    max_entries: int = 100
    _entries: dict[str, dict[str, object]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.max_entries <= 0:
            raise ValueError("max_entries deve essere positivo")

    def add(self, tile: TileRef, url: str, *, label: str = "") -> None:
        """Registra i metadati di una tile dopo aver validato l'URL."""
        if not validate_tile_url(url):
            raise ValueError(f"URL tile non valido: {url!r}")
        key = f"{tile.zoom}/{tile.x}/{tile.y}"
        if key not in self._entries and len(self._entries) >= self.max_entries:
            oldest = next(iter(self._entries))
            del self._entries[oldest]
        self._entries[key] = {"tile": tile.to_dict(), "url": url, "label": label}

    def get(self, tile: TileRef) -> dict[str, object] | None:
        return self._entries.get(f"{tile.zoom}/{tile.x}/{tile.y}")

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


__all__ = [
    "MapPoint",
    "TileCache",
    "TileRef",
    "export_html_map",
    "export_static_map",
    "render_svg_map",
    "tile_for_coordinate",
    "tile_url",
    "validate_tile_url",
]
