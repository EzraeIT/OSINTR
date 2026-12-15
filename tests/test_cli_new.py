"""Smoke test dei nuovi sottocomandi CLI (osintr.cli_new).

Solo stdlib, nessun network: tutti i comandi lavorano su argomenti o su
file JSON locali creati in una cartella temporanea. Almeno uno smoke
test per ogni sottocomando, più i rifiuti del gate di autorizzazione.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from osintr.cli_new import main_new

AUTH = ["--authorized", "--case-ref", "CASE-TEST-001", "--provenance", "dataset autorizzato"]


class CliNewTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, data) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            if isinstance(data, str):
                handle.write(data)
            else:
                json.dump(data, handle)
        return path

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main_new(list(argv))
        self.assertEqual(err.getvalue(), "", f"stderr inatteso per {argv}: {err.getvalue()}")
        return code, out.getvalue()

    def run_cli_expect_error(self, *argv: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main_new(list(argv))
        self.assertNotEqual(code, 0, f"atteso errore per {argv}")
        return code, err.getvalue()

    def assert_ok_json(self, argv, *needles: str) -> dict:
        code, out = self.run_cli(*argv)
        self.assertEqual(code, 0, f"exit {code} per {argv}: {out}")
        data = json.loads(out)
        for needle in needles:
            self.assertIn(needle, out)
        return data

    # --- geo ---
    def test_geo_parse_distance_bearing_geohash(self):
        data = self.assert_ok_json(["geo", "parse", "41.9028, 12.4964"], "41.9028")
        self.assertEqual(data["latitude"], 41.9028)
        data = self.assert_ok_json(
            ["geo", "distance", "--from", "41.9028, 12.4964", "--to", "45.4642, 9.19"],
            "distance_km",
        )
        self.assertAlmostEqual(data["distance_km"], 476.885, places=2)
        self.assert_ok_json(
            ["geo", "bearing", "--from", "41.9028, 12.4964", "--to", "45.4642, 9.19"],
            "bearing_degrees",
        )
        data = self.assert_ok_json(
            ["geo", "geohash", "--coordinate", "45.4642, 9.19"], "geohash"
        )
        self.assert_ok_json(["geo", "geohash", "--decode", data["geohash"]], "45.4642")

    def test_geo_invalid_coordinate_rejected(self):
        self.run_cli_expect_error("geo", "parse", "999, 999")

    def test_geo_bbox_geojson_density_map(self):
        points = self.write("punti.json", [
            {"lat": 45.4642, "lon": 9.19},
            {"lat": 45.4742, "lon": 9.20},
            {"lat": 45.4642, "lon": 9.20},
        ])
        self.assert_ok_json(["geo", "bbox", "--points", points], "latitude")
        self.assert_ok_json(
            ["geo", "bbox", "--center", "45.4642, 9.19", "--radius-km", "10"],
            "latitude",
        )
        geojson = self.write("punti.geojson", {
            "type": "FeatureCollection",
            "features": [
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [9.19, 45.4642]}, "properties": {}},
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [9.20, 45.4742]}, "properties": {}},
            ],
        })
        data = self.assert_ok_json(["geo", "geojson", "--file", geojson], "point_count")
        self.assertEqual(data["point_count"], 2)
        data = self.assert_ok_json(
            ["geo", "density", "--points", points, "--cell-size", "0.5", "--outliers"],
            "total_points",
        )
        self.assertEqual(data["total_points"], 3)
        out_path = os.path.join(self.dir, "mappa.svg")
        code, _ = self.run_cli("geo", "map", "--points", points, "--format", "svg", "--output", out_path)
        self.assertEqual(code, 0)
        with open(out_path, encoding="utf-8") as handle:
            self.assertIn("<svg", handle.read())

    # --- satellite ---
    def test_satellite(self):
        raster = self.write("raster.json", {"raster": [[1.0, 2.0], [3.0, 4.0]]})
        data = self.assert_ok_json(["satellite", "stats", "--file", raster], "mean")
        self.assertEqual(data["mean"], 2.5)
        bands = self.write("bande.json", {
            "nir": [[0.8, 0.6], [0.7, 0.5]],
            "red": [[0.2, 0.3], [0.25, 0.2]],
        })
        self.assert_ok_json(["satellite", "ndvi", "--file", bands], "mean_ndvi")
        change = self.write("change.json", {
            "before": [[1.0, 2.0], [3.0, 4.0]],
            "after": [[1.0, 2.0], [3.0, 9.0]],
        })
        self.assert_ok_json(["satellite", "change", "--file", change], "changed_pixels")
        self.assert_ok_json(["satellite", "quality", "--file", raster], "cloud_fraction")
        images = self.write("immagini.json", [
            {"name": "img1", "date": "2026-01-01", "resolution_m": 10.0}
        ])
        self.assert_ok_json(
            ["satellite", "report", "--title", "T", "--area", "A",
             "--images", images, "--finding", "nessuna variazione"],
            "validation_problems",
        )

    # --- radio ---
    def test_radio_cell_coverage_geojson_wifi(self):
        data = self.assert_ok_json(
            ["radio", "cell", "--mcc", "222", "--mnc", "1", "--cid", "12345",
             "--lat", "45.4642", "--lon", "9.19", "--radio", "LTE"],
            "valid",
        )
        self.assertTrue(data["valid"])
        self.assertEqual(data["country"], "Italia")
        cells = self.write("celle.json", [
            {"mcc": 222, "mnc": 1, "cid": 1, "latitude": 45.4642, "longitude": 9.19, "radio": "LTE"},
            {"mcc": 222, "mnc": 1, "cid": 2, "latitude": 45.4742, "longitude": 9.20, "radio": "LTE"},
        ])
        data = self.assert_ok_json(["radio", "coverage", "--file", cells], "total")
        self.assertEqual(data["total"], 2)
        out_path = os.path.join(self.dir, "celle.geojson")
        code, _ = self.run_cli("radio", "geojson", "--file", cells, "--output", out_path)
        self.assertEqual(code, 0)
        with open(out_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["type"], "FeatureCollection")
        wifi = self.write("wifi.json", [
            {"ssid": "ReteTest", "channel": 6, "security": "WPA2", "bssid": "AA:BB:CC:DD:EE:FF"},
            {"ssid": "Aperta", "channel": 1, "security": "OPEN"},
        ])
        self.assert_ok_json(["radio", "wifi", "--file", wifi], "security")

    def test_radio_triangulate_requires_auth(self):
        # Senza flag di autorizzazione il comando rifiuta (codice 2).
        self.run_cli_expect_error(
            "radio", "triangulate",
            "--tower", "222,1,1,45.4642,9.19,-70",
        )
        # Con autorizzazione: stima di zona con incertezza.
        data = self.assert_ok_json(
            ["radio", "triangulate",
             "--tower", "222,1,1,45.4642,9.19,-70",
             "--tower", "222,1,2,45.4742,9.20,-90",
             "--tower", "222,1,3,45.4642,9.20,-100"] + AUTH,
            "uncertainty_km",
        )
        self.assertEqual(data["method"], "weighted-centroid")
        self.assertGreater(data["uncertainty_km"], 0)

    # --- movement ---
    def test_movement_requires_auth(self):
        records = self.write("posizioni.json", [
            {"timestamp": "2026-12-10T10:00:00Z", "latitude": 45.4642, "longitude": 9.19},
            {"timestamp": "2026-12-10T10:20:00Z", "latitude": 45.4643, "longitude": 9.1901},
            {"timestamp": "2026-12-10T11:00:00Z", "latitude": 45.4742, "longitude": 9.20},
        ])
        self.run_cli_expect_error("movement", "reconstruct", "--file", records)
        data = self.assert_ok_json(
            ["movement", "reconstruct", "--file", records] + AUTH,
            "record_count",
        )
        self.assertEqual(data["record_count"], 3)

    # --- timeline ---
    def test_timeline(self):
        events = self.write("eventi.json", [
            {"event_id": "1", "timestamp": "2026-01-01T10:00:00Z", "title": "Primo"},
            {"event_id": "2", "timestamp": "2026-01-01T12:00:00Z", "title": "Secondo", "kind": "login"},
        ])
        data = self.assert_ok_json(["timeline", "build", "--file", events], "Primo")
        self.assertEqual(len(data), 2)
        code, out = self.run_cli("timeline", "build", "--file", events, "--format", "text")
        self.assertEqual(code, 0)
        self.assertIn("Primo", out)
        self.assert_ok_json(["timeline", "conflicts", "--file", events], "conflicts")
        self.assert_ok_json(["timeline", "intervals", "--file", events], "intervals")

    # --- dataset ---
    def test_dataset(self):
        records = self.write("dati.json", [
            {"id": 1, "value": 10}, {"id": 2, "value": 20},
            {"id": 2, "value": 20}, {"id": 3, "value": 30},
        ])
        schema = self.write("schema.json", {"id": "int", "value": "int"})
        data = self.assert_ok_json(
            ["dataset", "validate", "--file", records, "--schema", schema], "valid"
        )
        self.assertTrue(data["valid"])
        self.assert_ok_json(["dataset", "stats", "--file", records, "--fields", "value"], "value")
        data = self.assert_ok_json(
            ["dataset", "dedup", "--file", records, "--keys", "id"], "output_count"
        )
        self.assertEqual(data["output_count"], 3)
        right = self.write("destra.json", [{"id": 2, "extra": "x"}, {"id": 4, "extra": "y"}])
        data = self.assert_ok_json(
            ["dataset", "merge", "--left", records, "--right", right, "--key", "id"],
            "merged_count",
        )
        self.assertEqual(data["merged_count"], 5)
        many = self.write("molti.json", [{"v": v} for v in (1, 2, 3, 4, 5, 100)])
        self.assert_ok_json(["dataset", "anomalies", "--file", many, "--field", "v"], "anomalies")
        code, out = self.run_cli("dataset", "export", "--file", records, "--format", "csv")
        self.assertEqual(code, 0)
        self.assertIn("id,value", out)

    # --- threat ---
    def test_threat(self):
        data = self.assert_ok_json(["threat", "ioc", "8.8.8.8", "esempio.com"], "count")
        self.assertEqual(data["count"], 2)
        self.assert_ok_json(
            ["threat", "phishing", "http://paypal-secure-login.example.com/login",
             "--brand", "paypal"],
            "score",
        )
        self.assert_ok_json(
            ["threat", "brand", "paypal-secure-login.example.com", "--brands", "paypal"],
            "domain",
        )
        self.assert_ok_json(
            ["threat", "wallet", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
            "address",
        )
        indicators = self.write("indicatori.json", [
            {"value": "8.8.8.8", "kind": "ip"},
            {"value": "http://example.com", "kind": "url"},
        ])
        self.assert_ok_json(
            ["threat", "fraud-report", "--case-id", "CASE-1",
             "--indicators", indicators, "--analyst", "Tester"],
            "case_id",
        )

    # --- social ---
    def test_social(self):
        posts = self.write("post.json", [
            {"platform": "x", "handle": "brand", "text": "Novità #test @amico",
             "url": "https://example.com/p/1", "likes": 5, "shares": 1},
        ])
        self.assert_ok_json(["social", "analyze", "--file", posts], "total_posts")
        candidate = self.write("candidato.json", {
            "handle": "brand_official", "name": "Brand",
            "bio": "profilo ufficiale", "followers": 10,
        })
        self.assert_ok_json(
            ["social", "impersonation", "--candidate", candidate,
             "--brand", "Brand", "--handle", "brand", "--domain", "brand.example.com"],
            "score",
        )
        profile = self.write("profilo.json", {
            "handle": "sospetto", "followers": 12, "following": 9000,
            "bio": "guadagna subito!!!", "posts": 3,
        })
        self.assert_ok_json(["social", "scam", "--profile", profile], "score")

    # --- media ---
    def test_media(self):
        image = os.path.join(self.dir, "foto.jpg")
        with open(image, "wb") as handle:
            handle.write(b"\xff\xd8\xff\xe0" + b"\x00" * 32)
        data = self.assert_ok_json(["media", "image", "--file", image], "sha256")
        self.assertEqual(data["format"]["format"], "JPEG")
        metadata = self.write("video.json", {
            "duration_seconds": 60, "width": 1920, "height": 1080,
            "format": "mp4", "fps": 30,
        })
        self.assert_ok_json(
            ["media", "video", "--metadata", metadata,
             "--ocr-text", "testo letto", "--ocr-engine", "external"],
            "metadata_analysis",
        )
        items = self.write("voci.json", [
            {"type": "image", "reference": "foto.jpg", "sha256": "abc"},
            {"type": "video", "reference": "clip.mp4"},
        ])
        data = self.assert_ok_json(
            ["media", "report", "--title", "Report", "--items", items], "item_count"
        )
        self.assertEqual(data["item_count"], 2)

    # --- graph ---
    def test_graph(self):
        graph = self.write("grafo.json", {
            "nodes": [
                {"node_id": "a", "label": "Dominio A", "kind": "domain"},
                {"node_id": "b", "label": "Wallet B", "kind": "wallet"},
                {"node_id": "c", "label": "Dominio C", "kind": "domain"},
            ],
            "edges": [
                {"source": "a", "target": "b", "relation": "usa", "strength": 0.8,
                 "evidence": ["report1"], "sources": ["scan"]},
                {"source": "b", "target": "c", "relation": "usa", "strength": 0.6},
            ],
        })
        data = self.assert_ok_json(["graph", "build", "--file", graph], "metrics")
        self.assertEqual(len(data["nodes"]), 3)
        self.assertEqual(data["metrics"]["node_count"], 3)
        self.assertEqual(data["metrics"]["edge_count"], 2)
        self.assert_ok_json(["graph", "metrics", "--file", graph], "density")
        self.assert_ok_json(["graph", "clusters", "--file", graph], "clusters")

    # --- workflow ---
    def test_workflow(self):
        workflow = self.write("workflow.json", {
            "name": "pipeline", "steps": ["scan", "correlate", "report"],
            "metadata": {"owner": "tester"},
        })
        data = self.assert_ok_json(["workflow", "validate", "--file", workflow], "valid")
        self.assertEqual(data["workflow"]["name"], "pipeline")
        code, out = self.run_cli("workflow", "export", "--file", workflow)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["name"], "pipeline")
        self.assert_ok_json(
            ["workflow", "schedule", "--name", "daily", "--cron", "0 8 * * *",
             "--action", "scan"],
            "scheduled",
        )
        self.run_cli_expect_error(
            "workflow", "schedule", "--name", "x", "--cron", "non-valido",
            "--action", "scan",
        )

    def test_missing_file(self):
        code, err = self.run_cli_expect_error("geo", "geojson", "--file", "/non/esiste.json")
        self.assertEqual(code, 4)


if __name__ == "__main__":
    unittest.main()
