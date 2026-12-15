"""Test di geotag, affidabilità della fonte e verifica incrociata.

Solo stdlib, nessun network, solo dati sintetici di prova: nessuna
persona reale, nessuna vittima.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from osintr.cli_new import main_new
from osintr.geospatial.crosscheck import crosscheck_event, crosscheck_events
from osintr.geospatial.geotags import (
    geocode_city,
    geotag_to_record,
    geotags_to_records,
    lookup_city,
    normalize_city_name,
)
from osintr.geospatial.movement import (
    PositionRecord,
    reconstruct_movement,
    reliability_for_source,
    reliability_label,
)

AUTH = {
    "authorized": True,
    "case_ref": "CASE-PROVA",
    "provenance": "dati sintetici di prova",
}


class CityTableTestCase(unittest.TestCase):
    def test_normalize_strips_accents(self):
        self.assertEqual(normalize_city_name("  São   Paulo "), "sao paulo")
        self.assertEqual(normalize_city_name("Città del Messico"), "citta del messico")

    def test_lookup_known_and_alias(self):
        milano = lookup_city("Milano")
        assert milano is not None
        self.assertEqual((milano.latitude, milano.longitude), (45.4642, 9.19))
        self.assertEqual(milano.radius_m, 15000)
        self.assertEqual(milano.country_code, "IT")
        self.assertEqual(lookup_city("São Paulo").name, "San Paolo")
        self.assertEqual(lookup_city("Milan").name, "Milano")

    def test_lookup_unknown_is_none(self):
        self.assertIsNone(lookup_city("Città Inesistente"))

    def test_geocode_unknown_raises_without_inventing(self):
        with self.assertRaises(ValueError) as ctx:
            geocode_city("Città Inesistente")
        self.assertIn("non trovata", str(ctx.exception))


class GeotagConversionTestCase(unittest.TestCase):
    def test_geotag_uses_city_centre_and_radius(self):
        record, info = geotag_to_record(
            {
                "city": "Milano",
                "timestamp": "2026-11-20T14:30:00",
                "source": "Instagram, post del 20/11/2026, geotag Milano",
            }
        )
        self.assertEqual((record.latitude, record.longitude), (45.4642, 9.19))
        self.assertEqual(record.accuracy_m, 15000)
        self.assertEqual(record.effective_reliability, 0.3)
        self.assertEqual(record.reliability_label, "bassa")
        self.assertEqual(info["geocoded_by"], "tabella interna")

    def test_geotag_italian_keys(self):
        record, _ = geotag_to_record(
            {"città": "Roma", "data": "2026-11-25T09:00:00", "fonte": "geotag"}
        )
        self.assertEqual((record.latitude, record.longitude), (41.9028, 12.4964))

    def test_geotag_missing_city_or_timestamp(self):
        with self.assertRaises(ValueError):
            geotag_to_record({"timestamp": "2026-11-20T14:30:00"})
        with self.assertRaises(ValueError):
            geotag_to_record({"city": "Milano"})

    def test_geotags_unresolved_lists_cities(self):
        with self.assertRaises(ValueError) as ctx:
            geotags_to_records(
                [
                    {"city": "Milano", "timestamp": "2026-11-20T14:30:00"},
                    {"city": "Città Inesistente", "timestamp": "2026-11-21T10:00:00"},
                ]
            )
        self.assertIn("Città Inesistente", str(ctx.exception))

    def test_geotags_report_counts_crosscheck(self):
        _, report = geotags_to_records(
            [
                {
                    "city": "Roma",
                    "timestamp": "2026-11-25T09:00:00",
                    "source": "Instagram geotag",
                    "timezone": "America/Sao_Paulo",
                    "language": "pt",
                    "country": "BR",
                }
            ]
        )
        self.assertEqual(report["converted"], 1)
        self.assertEqual(report["crosscheck_findings"], 3)


class ReliabilityTestCase(unittest.TestCase):
    def test_deduced_from_source(self):
        self.assertEqual(reliability_for_source("traccia GPX"), 0.9)
        self.assertEqual(reliability_for_source("estrazione forense"), 0.9)
        self.assertEqual(reliability_for_source("Instagram geotag"), 0.3)
        self.assertEqual(reliability_for_source("bio Instagram"), 0.1)
        self.assertIsNone(reliability_for_source("fonte sconosciuta"))
        self.assertIsNone(reliability_for_source(""))

    def test_explicit_reliability_wins_and_validates(self):
        record = PositionRecord.from_dict(
            {
                "timestamp": "2026-01-01T10:00:00",
                "latitude": 45.4,
                "longitude": 9.19,
                "source": "GPS",
                "reliability": 0.7,
            }
        )
        self.assertEqual(record.effective_reliability, 0.7)
        with self.assertRaises(ValueError):
            PositionRecord.from_dict(
                {
                    "timestamp": "2026-01-01T10:00:00",
                    "latitude": 45.4,
                    "longitude": 9.19,
                    "reliability": 1.5,
                }
            )

    def test_neutral_default(self):
        record = PositionRecord.from_dict(
            {
                "timestamp": "2026-01-01T10:00:00",
                "latitude": 45.4,
                "longitude": 9.19,
                "source": "fonte non riconosciuta",
            }
        )
        self.assertEqual(record.effective_reliability, 0.5)
        self.assertEqual(record.reliability_label, "media")

    def test_labels(self):
        self.assertEqual(reliability_label(0.9), "alta")
        self.assertEqual(reliability_label(0.5), "media")
        self.assertEqual(reliability_label(0.3), "bassa")
        self.assertEqual(reliability_label(0.1), "molto bassa")

    def test_reconstruction_carries_reliability(self):
        records, _ = geotags_to_records(
            [
                {"city": "Milano", "timestamp": "2026-11-20T14:30:00", "source": "Instagram geotag"},
                {"city": "Roma", "timestamp": "2026-11-25T09:00:00", "source": "Instagram geotag"},
            ]
        )
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(summary.mean_reliability, 0.3)
        self.assertEqual(summary.min_reliability, 0.3)
        self.assertEqual(summary.legs[0].reliability, 0.3)
        self.assertTrue(any("Affidabilità media" in w for w in summary.warnings))

    def test_mixed_reliability_uses_weakest_link(self):
        records = [
            PositionRecord.from_dict(
                {
                    "timestamp": "2026-01-01T10:00:00",
                    "latitude": 45.4642,
                    "longitude": 9.19,
                    "source": "traccia GPX",
                }
            ),
            PositionRecord.from_dict(
                {
                    "timestamp": "2026-01-01T12:00:00",
                    "latitude": 41.9028,
                    "longitude": 12.4964,
                    "source": "Instagram geotag",
                }
            ),
        ]
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(summary.legs[0].reliability, 0.3)
        self.assertEqual(summary.mean_reliability, 0.6)


class CrossCheckTestCase(unittest.TestCase):
    def test_consistent_event_has_no_findings(self):
        self.assertEqual(
            crosscheck_event(
                {
                    "city": "Milano",
                    "timestamp": "2026-11-20T14:30:00",
                    "timezone": "Europe/Rome",
                    "language": "it",
                    "country": "IT",
                }
            ),
            [],
        )

    def test_mismatched_signals_produce_findings(self):
        findings = crosscheck_event(
            {
                "city": "Milano",
                "timestamp": "2026-11-20T14:30:00",
                "timezone": "America/Sao_Paulo",
                "language": "pt",
                "country": "BR",
            }
        )
        by_check = {f.check: f for f in findings}
        self.assertEqual(by_check["fuso_orario"].severity, "media")
        self.assertEqual(by_check["lingua"].severity, "bassa")
        self.assertEqual(by_check["paese"].severity, "media")
        for finding in findings:
            self.assertIn("non prova", finding.detail)

    def test_english_is_not_a_mismatch(self):
        self.assertEqual(
            crosscheck_event(
                {
                    "city": "Milano",
                    "timestamp": "2026-11-20T14:30:00",
                    "language": "en",
                }
            ),
            [],
        )

    def test_numeric_offset(self):
        findings = crosscheck_event(
            {
                "city": "Milano",
                "timestamp": "2026-11-20T14:30:00",
                "timezone": "-03:00",
            }
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "fuso_orario")

    def test_missing_signals_and_unknown_city(self):
        self.assertEqual(crosscheck_event({"city": "Milano", "timestamp": "2026-11-20T14:30:00"}), [])
        self.assertEqual(
            crosscheck_event(
                {"city": "Città Inesistente", "timestamp": "2026-11-20T14:30:00", "timezone": "+05:00"}
            ),
            [],
        )

    def test_ip_country_checked(self):
        findings = crosscheck_event(
            {
                "city": "Fortaleza",
                "timestamp": "2026-11-28T18:00:00",
                "ip_country": "US",
            }
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check, "paese")

    def test_crosscheck_events_report(self):
        report = crosscheck_events(
            [
                {"city": "Milano", "timestamp": "2026-11-20T14:30:00", "timezone": "Europe/Rome"},
                {"city": "Milano", "timestamp": "2026-11-21T10:00:00", "timezone": "-03:00"},
            ]
        )
        self.assertEqual([item["finding_count"] for item in report], [0, 1])


class GeotagCliTestCase(unittest.TestCase):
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

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main_new(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_from_geotags_json(self):
        src = self.write(
            "geotag.json",
            [
                {"city": "Milano", "timestamp": "2026-11-20T14:30:00", "source": "Instagram geotag"},
                {"city": "Roma", "timestamp": "2026-11-25T09:00:00", "source": "Instagram geotag"},
            ],
        )
        out_path = os.path.join(self.dir, "posizioni.json")
        code, out, err = self.run_cli(
            "movement", "from-geotags", "--file", src, "--output", out_path
        )
        self.assertEqual((code, err), (0, ""), out)
        # L'output include la riga "Salvato in: ..." prima del JSON.
        data = json.loads(out[out.index("{"):])
        self.assertEqual(data["converted"], 2)
        with open(out_path, encoding="utf-8") as handle:
            records = json.load(handle)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["effective_reliability"], 0.3)

    def test_from_geotags_csv(self):
        src = self.write(
            "geotag.csv",
            "city,timestamp,source,timezone,language\n"
            "Milano,2026-11-20T14:30:00,Instagram geotag,Europe/Rome,it\n",
        )
        out_path = os.path.join(self.dir, "posizioni.json")
        code, out, err = self.run_cli(
            "movement", "from-geotags", "--file", src, "--output", out_path
        )
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn('"converted": 1', out)

    def test_from_geotags_unknown_city_fails(self):
        src = self.write(
            "geotag.json",
            [{"city": "Città Inesistente", "timestamp": "2026-11-20T14:30:00"}],
        )
        code, _, err = self.run_cli(
            "movement",
            "from-geotags",
            "--file",
            src,
            "--output",
            os.path.join(self.dir, "posizioni.json"),
        )
        self.assertNotEqual(code, 0)
        self.assertIn("Città Inesistente", err)

    def test_crosscheck_cli(self):
        src = self.write(
            "eventi.json",
            [
                {"city": "Milano", "timestamp": "2026-11-20T14:30:00", "timezone": "Europe/Rome"},
                {"city": "Milano", "timestamp": "2026-11-21T10:00:00", "timezone": "-03:00"},
            ],
        )
        code, out, err = self.run_cli("movement", "crosscheck", "--file", src)
        self.assertEqual((code, err), (0, ""), out)
        data = json.loads(out)
        self.assertEqual(data["total_findings"], 1)


if __name__ == "__main__":
    unittest.main()
