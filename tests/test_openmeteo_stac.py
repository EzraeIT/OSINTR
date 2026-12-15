"""Test di Open-Meteo (meteo + quota) e STAC Planetary Computer.

Tutto con HTTP fittizio (``FakeHttp`` o stub locali): nessuna rete reale,
nessuna chiave, nessun dato personale. I dati fittizi sono realistici:
archivio di Milano 2026-12-01 con quota 138 m e scene Sentinel-2/Landsat
del catalogo STAC.
"""

from __future__ import annotations

import unittest
from datetime import date, timedelta

from osintr.geospatial.weather import (
    elevation_for,
    weather_context,
    weather_for,
)
from osintr.satellite.stac import search_scenes
from osintr.testing.fakes import FakeHttp, FakeResponse

MILANO_LAT = 45.4642
MILANO_LON = 9.19
MILANO_DAY = "2026-12-01"


def _milano_archive_payload() -> dict:
    """Archivio fittizio realistico: 24 ore di Milano, quota 138 m."""

    times = [f"{MILANO_DAY}T{hour:02d}:00" for hour in range(24)]
    temps = [2.0 + 0.3 * hour for hour in range(24)]  # 2.0 .. 8.9
    precs = [0.0] * 24
    precs[6] = 0.4
    precs[7] = 0.6
    winds = [5.0 + (hour % 5) for hour in range(24)]  # 5 .. 9
    return {
        "latitude": MILANO_LAT,
        "longitude": MILANO_LON,
        "elevation": 138.0,
        "hourly": {
            "time": times,
            "temperature_2m": temps,
            "precipitation": precs,
            "wind_speed_10m": winds,
        },
    }


def _stac_payload() -> dict:
    return {
        "type": "FeatureCollection",
        "numberMatched": 2,
        "features": [
            {
                "id": "S2B_MSIL2A_20261201T100031_N0511_R022_T32TNR_20261201T120000",
                "collection": "sentinel-2-l2a",
                "bbox": [9.0, 45.4, 9.3, 45.6],
                "properties": {
                    "datetime": "2026-12-01T10:00:31Z",
                    "eo:cloud_cover": 12.3,
                    "gsd": 10,
                    "platform": "Sentinel-2B",
                },
                "assets": {
                    "visual": {
                        "href": "https://planetarycomputer.microsoft.com/api/stac/v1/collections/sentinel-2-l2a/items/scene/visual.tif"
                    },
                    "B04": {
                        "href": "https://planetarycomputer.microsoft.com/api/stac/v1/collections/sentinel-2-l2a/items/scene/B04.tif"
                    },
                    "thumbnail": {
                        "href": "https://planetarycomputer.microsoft.com/api/stac/v1/collections/sentinel-2-l2a/items/scene/thumbnail.jpg"
                    },
                },
            },
            {
                "id": "LC08_L2SP_195029_20261201_20261205_02_T1",
                "collection": "landsat-c2-l2",
                "bbox": [9.0, 45.4, 9.3, 45.6],
                "properties": {
                    "datetime": "2026-12-01T09:45:00Z",
                    "eo:cloud_cover": 4.1,
                    "gsd": 30,
                    "platform": "LANDSAT_8",
                },
                "assets": {
                    "red": {
                        "href": "https://planetarycomputer.microsoft.com/api/stac/v1/collections/landsat-c2-l2/items/scene/red.tif"
                    },
                },
            },
        ],
    }


class _TimeoutHttp:
    """Stub che simula un timeout di rete (status 0, errore grezzo)."""

    delay = 0.0

    def get(self, url, headers=None, params=None):
        return FakeResponse(url, 0, {}, b"", error="TimeoutError: timed out")

    def post(self, url, data=None, headers=None):
        return FakeResponse(url, 0, {}, b"", error="TimeoutError: timed out")

    def request(self, url, method="GET", headers=None, data=None):
        return self.get(url, headers)


class _RaisingHttp:
    """Stub che simula un errore di trasporto sollevato dal client."""

    delay = 0.0

    def get(self, url, headers=None, params=None):
        raise ConnectionError("connessione rifiutata")

    def post(self, url, data=None, headers=None):
        raise ConnectionError("connessione rifiutata")

    def request(self, url, method="GET", headers=None, data=None):
        return self.get(url, headers)


class TestOpenMeteo(unittest.TestCase):
    def setUp(self):
        self.http = FakeHttp()
        self.http.add(
            "https://archive-api.open-meteo.com/v1/archive",
            _milano_archive_payload(),
            exact=False,
        )
        self.http.add(
            "https://api.open-meteo.com/v1/elevation",
            {"elevation": [138.0]},
            exact=False,
        )

    def test_archive_milano_success(self):
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, self.http)
        self.assertTrue(result.ok, result.status.error)
        report = result.data
        self.assertIsNotNone(report)
        assert report is not None
        self.assertEqual(report.day, MILANO_DAY)
        self.assertEqual(report.kind, "archive")
        self.assertEqual(report.elevation_m, 138.0)
        self.assertEqual(len(report.hourly), 24)
        self.assertEqual(report.temperature_min_c, 2.0)
        self.assertAlmostEqual(report.temperature_max_c, 8.9)
        self.assertAlmostEqual(report.precipitation_total_mm, 1.0)
        self.assertEqual(report.wind_max_kmh, 9.0)
        self.assertIn("138 m", report.summary_it())

    def test_forecast_uses_forecast_endpoint(self):
        http = FakeHttp()
        http.add(
            "https://api.open-meteo.com/v1/forecast",
            _milano_archive_payload(),
            exact=False,
        )
        future = (date.today() + timedelta(days=2)).isoformat()
        result = weather_for(MILANO_LAT, MILANO_LON, future, http, kind="forecast")
        self.assertTrue(result.ok, result.status.error)
        self.assertEqual(result.data.kind, "forecast")
        self.assertTrue(any("forecast" in call for call in http.calls))

    def test_elevation_milano(self):
        result = elevation_for(MILANO_LAT, MILANO_LON, self.http)
        self.assertTrue(result.ok, result.status.error)
        self.assertEqual(result.data, 138.0)

    def test_weather_context(self):
        result = weather_context(MILANO_LAT, MILANO_LON, MILANO_DAY, self.http)
        self.assertTrue(result.ok, result.status.error)
        ctx = result.data
        assert ctx is not None
        self.assertEqual(ctx["elevation_m"], 138.0)
        self.assertEqual(ctx["temperature_min_c"], 2.0)
        self.assertAlmostEqual(ctx["precipitation_total_mm"], 1.0)
        self.assertIn("il 2026-12-01", ctx["riepilogo"])
        self.assertIn("138 m", ctx["riepilogo"])
        self.assertIn("Open-Meteo", ctx["source"])

    def test_invalid_coordinates(self):
        for lat, lon in ((100.0, MILANO_LON), (MILANO_LAT, 200.0), ("x", MILANO_LON)):
            result = weather_for(lat, lon, MILANO_DAY, self.http)
            self.assertEqual(result.status.status, "error")
            self.assertIn("Coordinate non valide", result.status.error or "")
            result = elevation_for(lat, lon, self.http)
            self.assertEqual(result.status.status, "error")

    def test_invalid_dates(self):
        self.assertIn(
            "Data non valida",
            weather_for(MILANO_LAT, MILANO_LON, "2026-13-01", self.http).status.error or "",
        )
        self.assertIn(
            "Data non valida",
            weather_for(MILANO_LAT, MILANO_LON, "ieri", self.http).status.error or "",
        )
        future = (date.today() + timedelta(days=1)).isoformat()
        self.assertIn(
            "futuro",
            weather_for(MILANO_LAT, MILANO_LON, future, self.http).status.error or "",
        )
        self.assertIn(
            "1940",
            weather_for(MILANO_LAT, MILANO_LON, "1939-12-31", self.http).status.error or "",
        )
        past = (date.today() - timedelta(days=1)).isoformat()
        self.assertIn(
            "passato",
            weather_for(MILANO_LAT, MILANO_LON, past, self.http, kind="forecast").status.error or "",
        )
        far = (date.today() + timedelta(days=30)).isoformat()
        self.assertIn(
            "16 giorni",
            weather_for(MILANO_LAT, MILANO_LON, far, self.http, kind="forecast").status.error or "",
        )
        self.assertIn(
            "Tipo di meteo",
            weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, self.http, kind="ora").status.error or "",
        )

    def test_rate_limit_429(self):
        http = FakeHttp()
        http.add(
            "https://archive-api.open-meteo.com/v1/archive",
            {"error": "Rate limit exceeded"},
            status=429,
            exact=False,
        )
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, http)
        self.assertEqual(result.status.status, "error")
        error = result.status.error or ""
        self.assertIn("429", error)
        self.assertIn("riprova", error)
        self.assertNotIn("Rate limit exceeded", error)

    def test_service_unavailable_503(self):
        http = FakeHttp()
        http.add(
            "https://api.open-meteo.com/v1/elevation",
            {"error": "Service Unavailable"},
            status=503,
            exact=False,
        )
        result = elevation_for(MILANO_LAT, MILANO_LON, http)
        self.assertEqual(result.status.status, "error")
        self.assertIn("503", result.status.error or "")

    def test_timeout_no_traceback(self):
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, _TimeoutHttp())
        self.assertEqual(result.status.status, "error")
        error = result.status.error or ""
        self.assertIn("timeout", error.lower())
        self.assertNotIn("TimeoutError", error)
        result = elevation_for(MILANO_LAT, MILANO_LON, _TimeoutHttp())
        self.assertEqual(result.status.status, "error")

    def test_transport_exception_no_traceback(self):
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, _RaisingHttp())
        self.assertEqual(result.status.status, "error")
        self.assertIn("raggiungibile", result.status.error or "")

    def test_invalid_json_and_incomplete_hourly(self):
        http = FakeHttp()
        http.add(
            "https://archive-api.open-meteo.com/v1/archive",
            "non-json",
            exact=False,
        )
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, http)
        self.assertEqual(result.status.status, "error")
        self.assertIn("non valida", result.status.error or "")

        http = FakeHttp()
        payload = _milano_archive_payload()
        payload["hourly"]["temperature_2m"] = payload["hourly"]["temperature_2m"][:5]
        http.add(
            "https://archive-api.open-meteo.com/v1/archive",
            payload,
            exact=False,
        )
        result = weather_for(MILANO_LAT, MILANO_LON, MILANO_DAY, http)
        self.assertEqual(result.status.status, "error")
        self.assertIn("incompleta", result.status.error or "")


class TestStac(unittest.TestCase):
    BBOX = [9.0, 45.4, 9.3, 45.6]

    def setUp(self):
        self.http = FakeHttp()
        self.http.add(
            "https://planetarycomputer.microsoft.com/api/stac/v1/search",
            _stac_payload(),
        )

    def test_search_success(self):
        result = search_scenes(
            self.BBOX, "2026-12-01", "2026-12-10", self.http, max_cloud_cover=20
        )
        self.assertTrue(result.ok, result.status.error)
        data = result.data
        assert data is not None
        self.assertEqual(len(data.scenes), 2)
        self.assertEqual(data.total_matched, 2)
        sentinel = data.scenes[0]
        self.assertEqual(sentinel.collection, "sentinel-2-l2a")
        self.assertEqual(sentinel.cloud_cover_pct, 12.3)
        self.assertEqual(sentinel.resolution_m, 10.0)
        self.assertEqual(sentinel.platform, "Sentinel-2B")
        self.assertEqual(sentinel.acquired, "2026-12-01T10:00:31Z")
        landsat = data.scenes[1]
        self.assertEqual(landsat.collection, "landsat-c2-l2")
        self.assertEqual(landsat.cloud_cover_pct, 4.1)
        self.assertEqual(landsat.resolution_m, 30.0)
        # Solo riferimenti ai raster, mai scaricati: una sola chiamata POST.
        self.assertEqual(len(self.http.calls), 1)
        self.assertTrue(self.http.calls[0].startswith("POST "))
        self.assertIn("B04", sentinel.data_links)
        self.assertTrue(sentinel.data_links["B04"].endswith("B04.tif"))
        self.assertIsNotNone(sentinel.thumbnail_url)

    def test_search_no_scenes_ok(self):
        http = FakeHttp()
        http.add(
            "https://planetarycomputer.microsoft.com/api/stac/v1/search",
            {"type": "FeatureCollection", "numberMatched": 0, "features": []},
        )
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", http)
        self.assertTrue(result.ok, result.status.error)
        assert result.data is not None
        self.assertEqual(result.data.scenes, ())
        self.assertEqual(result.data.total_matched, 0)

    def test_invalid_bbox(self):
        bad_boxes = (
            [9.3, 45.4, 9.0, 45.6],  # minlon > maxlon
            [9.0, 45.6, 9.3, 45.4],  # minlat > maxlat
            [200.0, 45.4, 9.3, 45.6],  # lon fuori intervallo
            [9.0, -100.0, 9.3, 45.6],  # lat fuori intervallo
            [9.0, 45.4, 9.3],  # solo 3 valori
            "9,45,9.3,45.6",  # stringa, non sequenza
            [9.0, "x", 9.3, 45.6],  # valore non numerico
        )
        for bbox in bad_boxes:
            result = search_scenes(bbox, "2026-12-01", "2026-12-10", self.http)
            self.assertEqual(result.status.status, "error", bbox)
            self.assertIn("Area non valida", result.status.error or "")

    def test_invalid_dates_and_cloud_cover(self):
        self.assertIn(
            "Date non valide",
            search_scenes(self.BBOX, "2026-13-01", "2026-12-10", self.http).status.error or "",
        )
        self.assertIn(
            "inizio",
            search_scenes(self.BBOX, "2026-12-10", "2026-12-01", self.http).status.error or "",
        )
        self.assertIn(
            "Copertura nuvolosa",
            search_scenes(
                self.BBOX, "2026-12-01", "2026-12-10", self.http, max_cloud_cover=150
            ).status.error or "",
        )
        self.assertIn(
            "Limite non valido",
            search_scenes(
                self.BBOX, "2026-12-01", "2026-12-10", self.http, limit=0
            ).status.error or "",
        )
        self.assertIn(
            "collezione",
            search_scenes(
                self.BBOX, "2026-12-01", "2026-12-10", self.http, collections=[]
            ).status.error or "",
        )

    def test_rate_limit_429(self):
        http = FakeHttp()
        http.add(
            "https://planetarycomputer.microsoft.com/api/stac/v1/search",
            {"error": "Too many requests"},
            status=429,
        )
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", http)
        self.assertEqual(result.status.status, "error")
        error = result.status.error or ""
        self.assertIn("429", error)
        self.assertIn("riprova", error)
        self.assertNotIn("Too many requests", error)

    def test_service_unavailable_503(self):
        http = FakeHttp()
        http.add(
            "https://planetarycomputer.microsoft.com/api/stac/v1/search",
            {"error": "Service Unavailable"},
            status=503,
        )
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", http)
        self.assertEqual(result.status.status, "error")
        self.assertIn("503", result.status.error or "")

    def test_timeout_no_traceback(self):
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", _TimeoutHttp())
        self.assertEqual(result.status.status, "error")
        error = result.status.error or ""
        self.assertIn("timeout", error.lower())
        self.assertNotIn("TimeoutError", error)

    def test_transport_exception_no_traceback(self):
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", _RaisingHttp())
        self.assertEqual(result.status.status, "error")
        self.assertIn("raggiungibile", result.status.error or "")

    def test_invalid_json(self):
        http = FakeHttp()
        http.add(
            "https://planetarycomputer.microsoft.com/api/stac/v1/search",
            "non-json",
        )
        result = search_scenes(self.BBOX, "2026-12-01", "2026-12-10", http)
        self.assertEqual(result.status.status, "error")
        self.assertIn("non valida", result.status.error or "")


if __name__ == "__main__":
    unittest.main()
