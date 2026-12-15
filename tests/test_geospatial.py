"""Test dei moduli geospatial (stdlib unittest, nessun network)."""

from __future__ import annotations

import unittest

from osintr.geospatial.coordinates import (
    BoundingBox,
    Coordinate,
    bounding_box,
    bounding_box_around,
    decode_geohash,
    destination_point,
    encode_geohash,
    grid_cell,
    haversine_km,
    is_valid_coordinate,
    parse_coordinate,
    parse_dms,
)
from osintr.geospatial.density import (
    compare_areas,
    count_per_cell,
    detect_spatial_change,
    detect_spatial_outliers,
)
from osintr.geospatial.formats import (
    check_crs,
    detect_anomalies,
    parse_geo_csv,
    parse_gpx,
    parse_kml,
    validate_geospatial,
)
from osintr.geospatial.geojson import (
    bounding_box_geojson,
    count_features,
    extract_points,
    parse_feature_collection,
    to_feature,
    to_feature_collection,
    validate_geojson,
)
from osintr.geospatial.maps import (
    MapPoint,
    TileCache,
    TileRef,
    export_html_map,
    render_svg_map,
    tile_for_coordinate,
    tile_url,
    validate_tile_url,
)
from osintr.geospatial.terrain import (
    Boundary,
    DatasetCatalog,
    DatasetEntry,
    Landmark,
    analyze_dem,
    analyze_waterways,
    count_landmarks_by_kind,
    find_boundary,
    landmarks_within_radius,
    map_context,
    nearest_landmark,
    point_in_polygon,
    slope_grid,
)

ROME = Coordinate(41.9028, 12.4964)
MILAN = Coordinate(45.4642, 9.1900)


class TestCoordinates(unittest.TestCase):
    def test_haversine_rome_milan(self):
        distance = haversine_km(ROME, MILAN)
        self.assertAlmostEqual(distance, 477, delta=5)

    def test_parse_decimal_and_dms(self):
        parsed = parse_coordinate("41.9028, 12.4964")
        self.assertAlmostEqual(parsed.latitude, 41.9028)
        dms = parse_coordinate('41°54\'10"N, 12°29\'47"E')
        self.assertAlmostEqual(dms.latitude, 41.9028, places=3)
        self.assertAlmostEqual(parse_dms('41°54\'10"N', is_latitude=True), 41.9028, places=3)

    def test_geohash_roundtrip(self):
        code = encode_geohash(ROME, precision=8)
        decoded = decode_geohash(code)
        self.assertAlmostEqual(decoded.latitude, ROME.latitude, places=3)
        self.assertAlmostEqual(decoded.longitude, ROME.longitude, places=3)

    def test_bounding_box_and_grid(self):
        box = bounding_box([ROME, MILAN])
        self.assertEqual((box.min_latitude, box.max_latitude), (41.9028, 45.4642))
        self.assertTrue(box.contains(ROME))
        around = bounding_box_around(ROME, 10)
        self.assertTrue(around.contains(ROME))
        cell = grid_cell(ROME, 1.0)
        self.assertEqual(cell.center().latitude, cell.bounds().min_latitude + 0.5)
        dest = destination_point(ROME, 0.0, 100)
        self.assertGreater(dest.latitude, ROME.latitude)

    def test_invalid_coordinates(self):
        with self.assertRaises(ValueError):
            Coordinate(91.0, 0.0)
        with self.assertRaises(ValueError):
            Coordinate(0.0, 181.0)
        self.assertFalse(is_valid_coordinate(100.0, 0.0))
        with self.assertRaises(ValueError):
            parse_coordinate("non una coordinata")
        with self.assertRaises(ValueError):
            parse_coordinate("41.0")
        with self.assertRaises(ValueError):
            encode_geohash(ROME, precision=0)
        with self.assertRaises(ValueError):
            decode_geohash("!!!")
        with self.assertRaises(ValueError):
            grid_cell(ROME, 0)


class TestGeoJson(unittest.TestCase):
    FEATURE = {"type": "Feature", "geometry": {"type": "Point", "coordinates": [12.4964, 41.9028]},
               "properties": {"name": "Roma"}}
    COLLECTION = {"type": "FeatureCollection", "features": [
        FEATURE,
        {"type": "Feature", "geometry": {"type": "LineString", "coordinates": [[12.0, 41.0], [13.0, 42.0]]},
         "properties": {}},
    ]}

    def test_validate_and_parse(self):
        self.assertEqual(validate_geojson(self.COLLECTION)["type"], "FeatureCollection")
        features = parse_feature_collection(self.COLLECTION)
        self.assertEqual(len(features), 2)
        self.assertEqual(features[0].properties["name"], "Roma")

    def test_count_and_extract(self):
        counts = count_features(self.COLLECTION)
        self.assertEqual(counts["total"], 2)
        self.assertEqual(counts["Point"], 1)
        points = extract_points(self.COLLECTION)
        self.assertEqual(len(points), 3)
        box = bounding_box_geojson(self.COLLECTION)
        self.assertIsInstance(box, BoundingBox)

    def test_export_roundtrip(self):
        feature = to_feature({"type": "Point", "coordinates": [12.0, 41.0]}, {"a": 1})
        collection = to_feature_collection([feature])
        self.assertEqual(collection["type"], "FeatureCollection")
        self.assertEqual(count_features(collection)["total"], 1)

    def test_invalid_geojson(self):
        with self.assertRaises(ValueError):
            validate_geojson({"type": "FeatureCollection", "features": "no"})
        with self.assertRaises(ValueError):
            validate_geojson({"type": "Feature", "geometry": {"type": "Point", "coordinates": [200.0, 41.0]}})
        with self.assertRaises(ValueError):
            validate_geojson({"type": "Feature", "geometry": {"type": "Polygon", "coordinates": [[[0, 0], [1, 0], [1, 1]]]}})
        with self.assertRaises(ValueError):
            validate_geojson({"type": "Unknown"})
        with self.assertRaises(ValueError):
            bounding_box_geojson({"type": "FeatureCollection", "features": []})


class TestFormats(unittest.TestCase):
    KML = ('<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document>'
           '<Placemark><name>Roma</name><Point><coordinates>12.4964,41.9028</coordinates></Point></Placemark>'
           '</Document></kml>')
    GPX = ('<?xml version="1.0"?><gpx><wpt lat="41.9028" lon="12.4964"/>'
           '<trk><name>T1</name><trkseg><trkpt lat="41.0" lon="12.0"/><trkpt lat="42.0" lon="13.0"/></trkseg></trk></gpx>')

    def test_parse_kml(self):
        placemarks = parse_kml(self.KML)
        self.assertEqual(len(placemarks), 1)
        self.assertEqual(placemarks[0].name, "Roma")
        self.assertAlmostEqual(placemarks[0].coordinates[0].latitude, 41.9028)

    def test_parse_gpx(self):
        data = parse_gpx(self.GPX)
        self.assertEqual(len(data.waypoints), 1)
        self.assertEqual(len(data.tracks), 1)
        self.assertEqual(data.total_points(), 3)

    def test_parse_geo_csv(self):
        rows = parse_geo_csv("name,lat,lon\nRoma,41.9028,12.4964\nMilano,45.4642,9.19\n")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["coordinate"], ROME)

    def test_validate_geospatial_and_crs(self):
        result = validate_geospatial([ROME, Coordinate(0.0, 0.0)], crs="EPSG:4326")
        self.assertTrue(result.valid)
        self.assertTrue(any("isola nulla" in w for w in result.warnings))
        generic = check_crs("EPSG:99999")  # EPSG generico: valido con warning
        self.assertTrue(generic.valid)
        self.assertTrue(generic.warnings)
        self.assertFalse(check_crs("NON-CRS").valid)
        self.assertTrue(detect_anomalies([ROME, ROME]))

    def test_invalid_formats(self):
        with self.assertRaises(ValueError):
            parse_kml("<kml><unclosed>")
        with self.assertRaises(ValueError):
            parse_kml("<kml></kml>")
        with self.assertRaises(ValueError):
            parse_gpx("<gpx></gpx>")
        with self.assertRaises(ValueError):
            parse_geo_csv("a,b\n1,2\n")
        with self.assertRaises(ValueError):
            parse_geo_csv("lat,lon\n91,0\n")
        with self.assertRaises(ValueError):
            parse_geo_csv("")


class TestDensity(unittest.TestCase):
    POINTS = [Coordinate(41.0, 12.0), Coordinate(41.01, 12.01), Coordinate(41.02, 12.02),
              Coordinate(45.0, 9.0)]

    def test_count_per_cell(self):
        result = count_per_cell(self.POINTS, 1.0)
        self.assertEqual(result.total_points, 4)
        self.assertEqual(sum(c.count for c in result.cells), 4)
        self.assertEqual(result.densest_cells(1)[0].count, 3)

    def test_outliers(self):
        dense = [Coordinate(41.0 + i * 0.001, 12.0) for i in range(20)] + [Coordinate(45.0, 9.0)]
        outliers = detect_spatial_outliers(dense, 0.1, threshold_std=0.5)
        self.assertEqual(len(outliers), 1)
        self.assertEqual(outliers[0].count, 20)

    def test_compare_areas(self):
        comparison = compare_areas(self.POINTS, self.POINTS[:2], 1.0)
        self.assertEqual(comparison.total_a, 4)
        self.assertEqual(comparison.total_b, 2)
        self.assertTrue(any(row["difference"] != 0 for row in comparison.per_cell))

    def test_spatial_change(self):
        change = detect_spatial_change(self.POINTS, self.POINTS + [Coordinate(50.0, 10.0)], 1.0)
        added = change.added_cells()
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0].status, "added")
        removed = detect_spatial_change(self.POINTS, [], 1.0)
        self.assertTrue(all(c.status == "removed" for c in removed.changes))

    def test_invalid_density(self):
        with self.assertRaises(ValueError):
            count_per_cell(self.POINTS, 0)
        with self.assertRaises(ValueError):
            detect_spatial_outliers(self.POINTS, 1.0, threshold_std=0)


class TestTerrain(unittest.TestCase):
    SQUARE = [Coordinate(0.0, 0.0), Coordinate(0.0, 1.0), Coordinate(1.0, 1.0), Coordinate(1.0, 0.0)]

    def test_dem(self):
        stats = analyze_dem([[100.0, 110.0], [105.0, 120.0]])
        self.assertEqual(stats.min_elevation, 100.0)
        self.assertEqual(stats.max_elevation, 120.0)
        self.assertEqual(stats.max_slope, 15.0)
        slopes = slope_grid([[100.0, 110.0], [105.0, 120.0]])
        self.assertEqual(slopes[0][0], 10.0)

    def test_waterways(self):
        stats = analyze_waterways([[Coordinate(41.0, 12.0), Coordinate(42.0, 12.0)]])
        self.assertEqual(stats.count, 1)
        self.assertAlmostEqual(stats.total_length_km, 111.19, delta=1)

    def test_point_in_polygon_and_boundary(self):
        self.assertTrue(point_in_polygon(Coordinate(0.5, 0.5), self.SQUARE))
        self.assertFalse(point_in_polygon(Coordinate(2.0, 2.0), self.SQUARE))
        boundary = Boundary("Quadrato", tuple(self.SQUARE))
        self.assertTrue(boundary.contains(Coordinate(0.5, 0.5)))
        self.assertEqual(find_boundary(Coordinate(0.5, 0.5), [boundary]), boundary)
        self.assertIsNone(find_boundary(Coordinate(5.0, 5.0), [boundary]))

    def test_landmarks_and_context(self):
        landmarks = [Landmark("Colosseo", "monumento", ROME), Landmark("Duomo", "monumento", MILAN)]
        nearest, dist = nearest_landmark(ROME, landmarks)
        self.assertEqual(nearest.name, "Colosseo")
        self.assertAlmostEqual(dist, 0.0)
        nearby = landmarks_within_radius(ROME, landmarks, 10.0)
        self.assertEqual(len(nearby), 1)
        self.assertEqual(count_landmarks_by_kind(landmarks), {"monumento": 2})
        context = map_context(ROME, landmarks=landmarks, boundaries=[Boundary("Q", tuple(self.SQUARE))])
        self.assertEqual(context["landmark_count"], 1)

    def test_dataset_catalog(self):
        catalog = DatasetCatalog()
        catalog.add(DatasetEntry("DEM Italia", "ISTAT", "dem", tags=["quote"]))
        catalog.add(DatasetEntry("Fiumi", "Regione", "idrografia"))
        self.assertEqual(len(catalog.search("dem")), 1)
        self.assertEqual(catalog.list_kinds(), ["dem", "idrografia"])
        with self.assertRaises(ValueError):
            catalog.add(DatasetEntry("DEM Italia", "ISTAT", "dem"))

    def test_invalid_terrain(self):
        with self.assertRaises(ValueError):
            analyze_dem([])
        with self.assertRaises(ValueError):
            analyze_dem([[1.0, 2.0], [3.0]])
        with self.assertRaises(ValueError):
            analyze_waterways([[Coordinate(41.0, 12.0)]])
        with self.assertRaises(ValueError):
            point_in_polygon(ROME, [ROME])
        with self.assertRaises(ValueError):
            nearest_landmark(ROME, [])
        with self.assertRaises(ValueError):
            Boundary("", tuple(self.SQUARE))


class TestMaps(unittest.TestCase):
    POINTS = [MapPoint(ROME, "Roma"), MapPoint(MILAN, "Milano")]

    def test_render_svg(self):
        from osintr.geospatial.maps import MapPoint as MP
        svg = render_svg_map(self.POINTS, title="Italia")
        self.assertIn("<svg", svg)
        self.assertIn("Roma", svg)
        self.assertIn("<circle", svg)

    def test_export_html_static_no_external(self):
        html_doc = export_html_map(self.POINTS, title="Italia")
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Roma", html_doc)
        self.assertNotIn("cdn", html_doc.lower())
        self.assertNotIn("leaflet", html_doc.lower())
        # Nessuna risorsa esterna: niente src/href che carichi contenuti.
        # (L'xmlns SVG "http://www.w3.org/..." è solo un identificatore di namespace.)
        self.assertNotIn("src=", html_doc)
        self.assertNotIn("href=", html_doc)
        self.assertNotIn("https://", html_doc)

    def test_tiles(self):
        tile = tile_for_coordinate(ROME, 10)
        self.assertIsInstance(tile, TileRef)
        url = tile_url("https://example.com/tiles/{z}/{x}/{y}.png", tile)
        self.assertTrue(validate_tile_url(url))
        self.assertTrue(url.startswith("https://example.com/tiles/10/"))

    def test_tile_cache_metadata_only(self):
        cache = TileCache(max_entries=2)
        tile = TileRef(5, 10, 10)
        cache.add(tile, "https://example.com/tiles/5/10/10.png", label="test")
        self.assertEqual(len(cache), 1)
        self.assertIsNotNone(cache.get(tile))
        with self.assertRaises(ValueError):
            cache.add(tile, "http://example.com/tile.png")

    def test_invalid_maps(self):
        with self.assertRaises(ValueError):
            render_svg_map([])
        with self.assertRaises(ValueError):
            TileRef(20, 0, 0)
        with self.assertRaises(ValueError):
            TileRef(2, 99, 0)
        self.assertFalse(validate_tile_url("http://example.com/x.png"))
        self.assertFalse(validate_tile_url("https://user:pass@example.com/x.png"))
        with self.assertRaises(ValueError):
            tile_url("https://example.com/{z}/{x}.png", TileRef(1, 0, 0))
        with self.assertRaises(ValueError):
            MapPoint(ROME, "x", color="red")


if __name__ == "__main__":
    unittest.main()
