"""Test dei moduli satellite (stdlib unittest, nessun network)."""

from __future__ import annotations

import unittest

from osintr.satellite.images import (
    analyze_environment,
    analyze_image_quality,
    analyze_vegetation,
    cloud_coverage_from_mask,
    cloud_coverage_from_metadata,
    compare_images,
    compute_ndvi,
    compute_ndwi,
    crop_raster,
    detect_change,
    normalize_raster,
    raster_dimensions,
    raster_stats,
)
from osintr.satellite.reports import (
    SatelliteReport,
    generate_satellite_report,
    report_to_markdown,
    validate_report,
)


class TestSatelliteImages(unittest.TestCase):
    RASTER_A = [[0.0, 0.5], [1.0, 0.25]]
    RASTER_B = [[0.0, 0.5], [1.0, 0.75]]

    def test_raster_stats_and_dimensions(self):
        self.assertEqual(raster_dimensions(self.RASTER_A), (2, 2))
        stats = raster_stats(self.RASTER_A)
        self.assertEqual(stats.minimum, 0.0)
        self.assertEqual(stats.maximum, 1.0)
        self.assertAlmostEqual(stats.mean, 0.4375)
        self.assertEqual(stats.missing, 0)

    def test_normalize_and_crop(self):
        normalized = normalize_raster(self.RASTER_A)
        self.assertEqual(normalized[0][0], 0.0)
        self.assertEqual(normalized[1][0], 1.0)
        cropped = crop_raster([[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]], 0, 1, 1, 3)
        self.assertEqual(cropped, [[2.0, 3.0]])

    def test_compare_and_change_detection(self):
        comparison = compare_images(self.RASTER_A, self.RASTER_B, threshold=0.1)
        self.assertAlmostEqual(comparison.mean_absolute_difference, 0.125)
        self.assertAlmostEqual(comparison.changed_fraction, 0.25)
        change = detect_change(self.RASTER_A, self.RASTER_B, threshold=0.1)
        self.assertEqual(change.changed_pixels, 1)
        self.assertEqual(change.changed_fraction, 0.25)
        self.assertTrue(change.changed_mask[1][1])
        self.assertFalse(change.changed_mask[0][0])

    def test_cloud_coverage(self):
        self.assertAlmostEqual(cloud_coverage_from_mask([[1, 0], [0, 0]]), 0.25)
        self.assertAlmostEqual(cloud_coverage_from_metadata({"cloud_cover": 40}), 0.4)
        self.assertAlmostEqual(cloud_coverage_from_metadata({"cloud_fraction": 0.2}), 0.2)

    def test_image_quality(self):
        quality = analyze_image_quality(
            self.RASTER_A, {"resolution_m": 10, "cloud_cover": 5}
        )
        self.assertTrue(quality.usable)
        self.assertEqual(quality.resolution_m, 10.0)
        self.assertAlmostEqual(quality.completeness, 1.0)
        cloudy = analyze_image_quality(self.RASTER_A, {"resolution_m": 10, "cloud_cover": 90})
        self.assertFalse(cloudy.usable)
        self.assertTrue(cloudy.issues)

    def test_ndvi_and_vegetation(self):
        nir = [[0.8, 0.6], [0.2, 0.1]]
        red = [[0.2, 0.2], [0.2, 0.1]]
        ndvi = compute_ndvi(nir, red)
        self.assertAlmostEqual(ndvi[0][0], 0.6)
        self.assertAlmostEqual(ndvi[1][1], 0.0)
        ndwi = compute_ndwi([[0.5]], [[0.1]])
        self.assertAlmostEqual(ndwi[0][0], (0.5 - 0.1) / 0.6)
        vegetation = analyze_vegetation(nir, red)
        self.assertGreater(vegetation.vegetated_fraction, 0)
        self.assertEqual(sum(vegetation.classes.values()), 4)
        env = analyze_environment(nir, red, [[0.5, 0.5], [0.5, 0.5]])
        self.assertIn("ndvi", env)
        self.assertIn("ndwi", env)
        self.assertIn("vegetation", env)

    def test_invalid_rasters(self):
        with self.assertRaises(ValueError):
            raster_stats([])
        with self.assertRaises(ValueError):
            raster_stats([[1.0, 2.0], [3.0]])
        with self.assertRaises(ValueError):
            raster_stats([[float("nan")]])
        with self.assertRaises(ValueError):
            compare_images(self.RASTER_A, [[1.0]])
        with self.assertRaises(ValueError):
            crop_raster(self.RASTER_A, 0, 5, 0, 1)
        with self.assertRaises(ValueError):
            normalize_raster(self.RASTER_A, new_min=1.0, new_max=0.0)
        with self.assertRaises(ValueError):
            cloud_coverage_from_mask([[2]])
        with self.assertRaises(ValueError):
            cloud_coverage_from_metadata({"cloud_cover": 150})
        with self.assertRaises(ValueError):
            cloud_coverage_from_metadata({})
        with self.assertRaises(ValueError):
            compute_ndvi(self.RASTER_A, [[1.0]])
        with self.assertRaises(ValueError):
            analyze_image_quality(self.RASTER_A, {"resolution_m": -5})


class TestSatelliteReports(unittest.TestCase):
    def _report(self):
        return generate_satellite_report(
            title="Analisi area test",
            area="Lazio, Italia",
            images=[{"name": "S2-2026-01", "date": "2026-01-15", "resolution_m": 10,
                     "cloud_fraction": 0.05, "source": "Sentinel-2"}],
            comparison={"changed_fraction": 0.12, "mean_absolute_difference": 0.03},
            findings=["Aumento della vegetazione nel quadrante nord."],
        )

    def test_generate_report(self):
        report = self._report()
        self.assertIsInstance(report, SatelliteReport)
        self.assertEqual(len(report.images), 1)
        self.assertEqual(report.images[0].name, "S2-2026-01")
        self.assertTrue(report.limitations)  # limitazioni di default
        self.assertEqual(validate_report(report), [])

    def test_report_to_markdown(self):
        markdown = report_to_markdown(self._report())
        self.assertIn("# Analisi area test", markdown)
        self.assertIn("Lazio", markdown)
        self.assertIn("S2-2026-01", markdown)
        self.assertIn("Aumento della vegetazione", markdown)
        self.assertIn("## Limitazioni", markdown)
        self.assertIn("non identifica persone", markdown)

    def test_report_from_dict(self):
        report = self._report()
        markdown = report_to_markdown(report.to_dict())
        self.assertIn("# Analisi area test", markdown)

    def test_validate_report_problems(self):
        problems = validate_report({"title": "", "area": "", "images": [], "limitations": []})
        self.assertTrue(problems)
        self.assertEqual(validate_report(self._report().to_dict()), [])

    def test_invalid_reports(self):
        with self.assertRaises(ValueError):
            generate_satellite_report(title="", area="X")
        with self.assertRaises(ValueError):
            generate_satellite_report(title="T", area="X", images=[{"name": "solo-nome"}])
        with self.assertRaises(ValueError):
            generate_satellite_report(title="T", area="X",
                                      images=[{"name": "img", "date": "2026-01-01", "cloud_fraction": 2.0}])
        with self.assertRaises(ValueError):
            generate_satellite_report(title="T", area="X", findings=["ok", ""])
        with self.assertRaises(ValueError):
            report_to_markdown({"title": "", "area": ""})
        with self.assertRaises(ValueError):
            report_to_markdown("non un report")


if __name__ == "__main__":
    unittest.main()
