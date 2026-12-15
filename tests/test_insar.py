"""Test InSAR EGMS/HyP3: parser CSV, tile, dormiente, mock HyP3."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from osintr.sources.insar import (
    Hyp3Config,
    Hyp3Source,
    egms_tile,
    format_insar_text,
    insar_report,
    laea_epsg3035,
    parse_egms_csv,
)

ELCHE = (38.2699, -0.7126)
ARENALES = (38.2477, -0.5219)

CSV = """pid,latitude,longitude,easting,northing,mean_velocity,temporal_coherence,rmse_ts,20200105,20200601,20210103
1,38.26995,-0.71265,0,0,-2.5,0.91,1.2,0.0,-1.1,-2.4
2,38.27050,-0.71300,0,0,-4.0,0.85,1.8,0.0,-2.0,-3.9
3,38.30000,-0.80000,0,0,1.5,0.70,2.5,0.0,0.7,1.4
4,38.26980,-0.71240,0,0,0.5,0.95,0.9,0.0,0.2,0.5
"""


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status = status
        self._payload = payload or {}
        self.text = json.dumps(self._payload)
        self.body = self.text.encode()
        self.error = ""
        self.headers = {}
        self.url = ""
        self.set_cookies = []

    @property
    def ok(self):
        return 200 <= self.status < 300

    def json(self):
        return self._payload


class FakeHttp:
    def __init__(self):
        self.calls = []

    def post(self, url, data=None, headers=None):
        self.calls.append(("POST", url, data, headers))
        if "find_or_create_token" in url:
            return FakeResponse(200, {"access_token": "tok-test"})
        if url.endswith("/jobs"):
            return FakeResponse(
                200, {"jobs": [{"job_id": "job-1", "status_code": "PENDING"}]}
            )
        return FakeResponse(404, {})

    def get(self, url, headers=None, params=None):
        self.calls.append(("GET", url, None, headers))
        if url.endswith("/user"):
            return FakeResponse(
                200, {"user_id": "giorgio", "remaining_credits": 8000}
            )
        if "/jobs/" in url:
            return FakeResponse(
                200,
                {
                    "job_id": "job-1",
                    "status_code": "SUCCEEDED",
                    "files": [{"filename": "prod.zip", "url": "https://x/y"}],
                },
            )
        return FakeResponse(404, {})


class TestEgms(unittest.TestCase):
    def test_laea_origin(self):
        x, y = laea_epsg3035(52.0, 10.0)
        self.assertAlmostEqual(x, 4321000.0, delta=1.0)
        self.assertAlmostEqual(y, 3210000.0, delta=1.0)

    def test_tile_elche_plausible(self):
        tile = egms_tile(*ELCHE)
        self.assertRegex(tile["tile"], r"^E\d+N\d+$")
        # Spagna sud-est: x EPSG:3035 circa 3.3-3.6M, y circa 1.7-1.9M
        self.assertTrue(3_000_000 < tile["epsg3035_x"] < 3_900_000)
        self.assertTrue(1_500_000 < tile["epsg3035_y"] < 2_100_000)

    def test_parse_csv_nearest_and_stats(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False
        ) as handle:
            handle.write(CSV)
            path = handle.name
        try:
            result = parse_egms_csv(path, *ELCHE, radius_m=500)
        finally:
            os.unlink(path)
        self.assertTrue(result.ok, result.status.error)
        data = result.data
        self.assertEqual(data["punti_nel_raggio"], 3)
        self.assertEqual(data["righe_scansionate"], 4)
        stats = data["statistiche_velocita_mm_anno"]
        self.assertEqual(stats["minima_piu_subsidenza"], -4.0)
        self.assertEqual(stats["massima_piu_sollevamento"], 0.5)
        series = data["serie_temporale_punto_piu_vicino"]
        self.assertEqual(len(series), 3)
        self.assertEqual(series[0]["data"], "2020-01-05")
        self.assertIn("decorrelano", data["_note"])

    def test_parse_csv_no_points_is_absence_not_stable(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False
        ) as handle:
            handle.write(CSV)
            path = handle.name
        try:
            result = parse_egms_csv(path, *ARENALES, radius_m=100)
        finally:
            os.unlink(path)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["punti_nel_raggio"], 0)
        self.assertIn("assenza di misura", result.data["esito"])

    def test_parse_csv_wrong_format_italian_error(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False
        ) as handle:
            handle.write("a,b,c\n1,2,3\n")
            path = handle.name
        try:
            result = parse_egms_csv(path, *ELCHE)
        finally:
            os.unlink(path)
        self.assertFalse(result.ok)
        self.assertIn("non riconosciuto come EGMS", result.status.error)

    def test_report_without_csv_invents_nothing(self):
        result = insar_report(*ELCHE, environ={})
        self.assertTrue(result.ok)
        egms = result.data["egms"]
        self.assertIn("egms.land.copernicus.eu", egms["explorer_url"])
        self.assertIn("Nessun dato", egms["dati"])
        self.assertFalse(egms["setup"]["service_key_presente"])
        text = format_insar_text(result.data)
        self.assertIn("INSAR", text)
        self.assertIn("Limiti:", text)


class TestHyp3(unittest.TestCase):
    def test_dormant_without_credentials(self):
        result = Hyp3Source(FakeHttp(), Hyp3Config()).user()
        self.assertEqual(result.status.status, "skipped")
        self.assertIn("Earthdata", result.status.reason)
        report = insar_report(*ELCHE, source="hyp3", environ={})
        self.assertFalse(report.data["hyp3"]["credenziali_configurate"])

    def test_submit_requires_two_granules(self):
        source = Hyp3Source(
            FakeHttp(), Hyp3Config(username="u", password="p")
        )
        result = source.submit_insar(["S1A_ONLY"])
        self.assertFalse(result.ok)
        self.assertIn("2 granuli", result.status.error)

    def test_user_and_submit_mock(self):
        http = FakeHttp()
        source = Hyp3Source(http, Hyp3Config(username="u", password="p"))
        user = source.user()
        self.assertTrue(user.ok, user.status.error)
        self.assertEqual(user.data["remaining_credits"], 8000)
        sent = source.submit_insar(["S1A_G1", "S1A_G2"])
        self.assertTrue(sent.ok, sent.status.error)
        payload = json.loads(http.calls[-1][2].decode())
        self.assertEqual(payload["jobs"][0]["job_type"], "INSAR_GAMMA")
        self.assertEqual(
            payload["jobs"][0]["job_parameters"]["granules"],
            ["S1A_G1", "S1A_G2"],
        )
        job = source.job("job-1")
        self.assertEqual(job.data["status_code"], "SUCCEEDED")
        # password mai nei payload inviati a HyP3
        self.assertNotIn(b'"p"', http.calls[-1][2] or b"")

    def test_report_submit_only_with_flag(self):
        env = {"EARTHDATA_USERNAME": "u", "EARTHDATA_PASSWORD": "p"}
        http = FakeHttp()
        report = insar_report(
            *ELCHE, source="hyp3", http=http, environ=env
        )
        self.assertIn("non inviato", report.data["hyp3"]["invio"])
        posts = [c for c in http.calls if c[0] == "POST" and c[1].endswith("/jobs")]
        self.assertEqual(posts, [])


if __name__ == "__main__":
    unittest.main()
