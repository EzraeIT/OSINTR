"""Regressioni geo/indirizzi/coordinate 0.18.32, solo sintetici."""

import math
import unittest
from datetime import datetime, timezone

from osintr.analysis.entities import assess_declared_address
from osintr.geospatial.coordinates import (
    Coordinate, bounding_box, bounding_box_around, destination_point,
    grid_cell, parse_coordinate,
)
from osintr.geospatial.formats import parse_geo_csv, parse_gpx, parse_kml
from osintr.geospatial.geojson import extract_points, validate_geometry
from osintr.geospatial.geotags import geocode_city, geotag_to_record
from osintr.geospatial.maps import MapPoint, render_svg_map, tile_url, validate_tile_url
from osintr.geospatial.movement import PositionRecord, reconstruct_movement
from osintr.sources.geocoding import GeocodingSources, cnpj_address_text


class _Response:
    status = 200
    headers = {}
    error = ""

    def __init__(self, payload):
        self.payload = payload
        self.text = "[]"

    def json(self):
        return self.payload


class _Http:
    delay = 1.0

    def __init__(self, payload):
        self.payload = payload
        self.urls = []

    def get(self, url, headers=None):
        self.urls.append(url)
        return _Response(self.payload)


def _hit(lat, lon, country="it", house="12", postcode="00100"):
    return {
        "display_name": "Via Sintetica 12, Citta Sintetica",
        "lat": str(lat), "lon": str(lon), "class": "building", "type": "yes",
        "osm_id": int(abs(lat * 1000 + lon)), "importance": 0.5,
        "boundingbox": [str(lat - .001), str(lat + .001), str(lon - .001), str(lon + .001)],
        "address": {
            "house_number": house, "road": "Via Sintetica", "postcode": postcode,
            "city": "Citta Sintetica", "country_code": country,
        },
    }


class TestGeoAddress01832(unittest.TestCase):
    def test_corroborated_components(self):
        http = _Http([_hit(10, 20)])
        result = GeocodingSources(http).geocode(
            "Via Sintetica 12, 00100 Citta Sintetica", expected_country="IT"
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["match_status"], "corroborated")
        self.assertTrue(result.data["precise"])
        self.assertFalse(result.data["identity_assertion"])
        self.assertIn("limit=5", http.urls[0])
        self.assertNotIn("countrycodes", http.urls[0])

    def test_ambiguous_candidates_no_country_mismatch(self):
        payload = [_hit(10, 20, "it"), _hit(30, 40, "it")]
        result = GeocodingSources(_Http(payload)).geocode(
            "Via Sintetica 12, 00100 Citta Sintetica", expected_country="IT"
        )
        self.assertEqual(result.data["match_status"], "ambiguous")
        self.assertFalse(result.data["precise"])
        findings = assess_declared_address(result.data, "Via Sintetica 12", "IT", "test")
        self.assertEqual([f.code for f in findings], ["GEO_ADDRESS_VAGUE"])

    def test_conflicting_house_number_inconclusive(self):
        result = GeocodingSources(_Http([_hit(10, 20, house="99")])).geocode(
            "Via Sintetica 12, Citta Sintetica", expected_country="IT"
        )
        self.assertEqual(result.data["match_status"], "inconclusive")
        self.assertIn("house_number", result.data["conflicting_components"])

    def test_malformed_candidates_are_error_not_absence(self):
        result = GeocodingSources(_Http([{"lat": "nan", "lon": "20"}, "x"])).geocode(
            "Via Sintetica 12"
        )
        self.assertEqual(result.status.status, "error")

    def test_cnpj_address_includes_postcode_country(self):
        text = cnpj_address_text({
            "logradouro": "Rua Sintetica", "numero": "12", "municipio": "Cidade Sintetica",
            "uf": "ZZ", "cep": "00000-000",
        })
        self.assertIn("00000-000", text)
        self.assertTrue(text.endswith("Brasil"))


class TestCoordinates01832(unittest.TestCase):
    def test_bool_and_contradictions_rejected(self):
        with self.assertRaises(ValueError):
            Coordinate(True, 20)
        with self.assertRaises(ValueError):
            parse_coordinate("-10N, 20E")
        with self.assertRaises(ValueError):
            parse_coordinate("10.5°30'N, 20E")
        with self.assertRaises(ValueError):
            destination_point(Coordinate(10, 20), math.nan, 1)

    def test_antimeridian_box_and_grid_edge(self):
        box = bounding_box([Coordinate(10, 179), Coordinate(12, -179)])
        self.assertTrue(box.crosses_antimeridian)
        self.assertEqual(box.longitude_span_degrees, 2)
        self.assertTrue(box.contains(Coordinate(11, 180)))
        around = bounding_box_around(Coordinate(10, 179.9), 50)
        self.assertTrue(around.crosses_antimeridian)
        cell = grid_cell(Coordinate(90, 180), 1)
        self.assertEqual((cell.row, cell.column), (179, 359))
        self.assertLessEqual(cell.bounds().max_latitude, 90)


class TestFormatsMaps01832(unittest.TestCase):
    def test_xml_dtd_and_gpx_route_and_csv_bom(self):
        with self.assertRaises(ValueError):
            parse_kml('<!DOCTYPE x [<!ENTITY e "x">]><kml/>')
        gpx = parse_gpx(
            '<gpx><rte><name>Rotta sintetica</name>'
            '<rtept lat="10" lon="20"/><rtept lat="11" lon="21"/></rte></gpx>'
        )
        self.assertEqual(gpx.total_points(), 2)
        rows = parse_geo_csv("\ufefflat,lon\n10,20\n")
        self.assertEqual(rows[0]["coordinate"], Coordinate(10, 20))
        with self.assertRaises(ValueError):
            parse_geo_csv("lat,lat,lon\n10,10,20\n")

    def test_geojson_collection_bbox_crs(self):
        geom = {"type": "GeometryCollection", "geometries": [
            {"type": "Point", "coordinates": [20, 10, 5]},
        ]}
        validate_geometry(geom)
        feature = {"type": "Feature", "geometry": geom, "properties": {}}
        self.assertEqual(extract_points(feature), [Coordinate(10, 20)])
        with self.assertRaises(ValueError):
            validate_geometry({"type": "Point", "coordinates": [20, 10], "bbox": [0, 50, 10, 40]})
        with self.assertRaises(ValueError):
            validate_geometry({"type": "Point", "coordinates": [20, 10],
                               "crs": {"properties": {"name": "EPSG:3857"}}})

    def test_map_center_antimeridian_and_tile_secrets(self):
        svg = render_svg_map([MapPoint(Coordinate(10, 20), "Sintetico")], width=400, height=300)
        self.assertIn('cx="200.0" cy="150.0"', svg)
        svg = render_svg_map([
            MapPoint(Coordinate(10, 179)), MapPoint(Coordinate(10, -179)),
        ], width=400, height=300)
        self.assertIn("Lon 179.0000", svg)
        self.assertFalse(validate_tile_url("https://tiles.example/{z}/{x}/{y}.png?api_key=segreto"))
        with self.assertRaises(ValueError):
            tile_url("https://{z}.example/{x}/{y}.png", type("T", (), {"zoom": 1, "x": 0, "y": 0})())


class TestGeotagMovement01832(unittest.TestCase):
    def test_ambiguous_external_city_and_accuracy_floor(self):
        with self.assertRaises(ValueError):
            geocode_city("Citta Sintetica", geocoder=lambda name: {
                "name": name, "latitude": 10, "longitude": 20,
                "radius_m": 1000, "match_status": "ambiguous",
            })
        record, _ = geotag_to_record(
            {"city": "Citta Sintetica", "timestamp": "2026-01-01T00:00:00Z", "accuracy_m": 1},
            geocoder=lambda name: {
                "name": name, "latitude": 10, "longitude": 20, "radius_m": 5000,
            },
        )
        self.assertEqual(record.accuracy_m, 5000)

    def test_same_timestamp_anomaly_and_circular_stop(self):
        ts = datetime(2026, 1, 1, tzinfo=timezone.utc)
        records = [
            PositionRecord(ts, 10, 179.999, accuracy_m=10),
            PositionRecord(ts, 10, -179.999, accuracy_m=10),
            PositionRecord(datetime(2026, 1, 1, 1, tzinfo=timezone.utc), 10, -179.999, accuracy_m=10),
        ]
        summary = reconstruct_movement(
            records, authorized=True, case_ref="SINTETICO", provenance="fixture sintetica"
        )
        self.assertTrue(summary.legs[0].anomalous_speed)
        self.assertTrue(summary.stops)
        self.assertGreater(abs(summary.stops[0].longitude), 179)


if __name__ == "__main__":
    unittest.main()
