"""Test per triangolazione (radio) e ricostruzione movimenti (geospatial).

Solo stdlib, nessun network. Verifica: stime con 1/2/3+ torri,
incertezza, rifiuto senza autorizzazione, audit log, movimenti con
gap, velocità anomale e soste.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from osintr.analysis.audit import AuditLog
from osintr.geospatial import (
    PositionRecord,
    records_from_dicts,
    reconstruct_movement,
)
from osintr.radio import (
    PositionEstimate,
    TowerObservation,
    coverage_radius_km,
    estimate_position,
    rssi_weight,
)

AUTH = {
    "authorized": True,
    "case_ref": "CASE-TEST-001",
    "provenance": "dataset autorizzato, dispositivo proprio",
}


def _tower(lat, lon, **kwargs):
    base = {"mcc": 222, "mnc": 1, "cid": 12345,
            "latitude": lat, "longitude": lon, "source": "dataset-test"}
    base.update(kwargs)
    return TowerObservation(**base)


def _ts(hour, minute=0):
    return datetime(2026, 12, 10, hour, minute, tzinfo=timezone.utc)


class TestTriangulation(unittest.TestCase):
    def test_one_tower(self):
        est = estimate_position([_tower(45.4642, 9.19, rssi_dbm=-85)], **AUTH)
        self.assertIsInstance(est, PositionEstimate)
        self.assertEqual(est.method, "single-tower")
        self.assertEqual(est.towers_used, 1)
        self.assertAlmostEqual(est.latitude, 45.4642)
        self.assertAlmostEqual(est.longitude, 9.19)
        self.assertEqual(est.confidence, "bassa")
        self.assertGreater(est.uncertainty_km, 0)
        self.assertIn("non forniscono la posizione reale", est.warnings[0])

    def test_two_towers(self):
        est = estimate_position(
            [_tower(45.4642, 9.19), _tower(45.4742, 9.20)], **AUTH
        )
        self.assertEqual(est.method, "two-tower-midpoint")
        self.assertEqual(est.towers_used, 2)
        self.assertEqual(est.confidence, "bassa")
        self.assertGreater(est.uncertainty_km, 0)

    def test_three_towers_weighted(self):
        est = estimate_position(
            [
                _tower(45.4642, 9.19, cid=1, rssi_dbm=-70),
                _tower(45.4742, 9.20, cid=2, rssi_dbm=-90),
                _tower(45.4642, 9.20, cid=3, rssi_dbm=-100),
            ],
            **AUTH,
        )
        self.assertEqual(est.method, "weighted-centroid")
        self.assertEqual(est.towers_used, 3)
        self.assertEqual(est.confidence, "media")
        # La torre con segnale più forte attira il centroide.
        self.assertLess(abs(est.latitude - 45.4642), 0.01)
        self.assertNotEqual(est.confidence, "alta")

    def test_confidence_never_high(self):
        est = estimate_position(
            [_tower(45.0 + i * 0.01, 9.0, cid=i + 1) for i in range(5)],
            **AUTH,
        )
        self.assertNotEqual(est.confidence, "alta")

    def test_rejects_without_authorization(self):
        obs = [_tower(45.4642, 9.19)]
        with self.assertRaises(ValueError):
            estimate_position(obs, authorized=False,
                              case_ref="X", provenance="Y")
        with self.assertRaises(ValueError):
            estimate_position(obs, authorized=True,
                              case_ref="", provenance="Y")
        with self.assertRaises(ValueError):
            estimate_position(obs, authorized=True,
                              case_ref="X", provenance="")
        with self.assertRaises(ValueError):
            estimate_position([], **AUTH)

    def test_audit_log_recorded(self):
        audit = AuditLog()
        estimate_position([_tower(45.4642, 9.19)], audit=audit,
                          actor="tester", **AUTH)
        self.assertEqual(len(audit), 1)
        entry = audit.entries[0]
        self.assertEqual(entry.case_ref, "CASE-TEST-001")
        self.assertIn("triangulation", entry.action)

    def test_coverage_radius(self):
        self.assertAlmostEqual(coverage_radius_km(rssi_dbm=-85), 3.0)
        self.assertAlmostEqual(coverage_radius_km(timing_advance=10), 5.5)
        self.assertAlmostEqual(coverage_radius_km(), 5.0)
        with self.assertRaises(ValueError):
            coverage_radius_km(timing_advance=-1)

    def test_rssi_weight(self):
        self.assertEqual(rssi_weight(None), 1.0)
        self.assertGreater(rssi_weight(-70), rssi_weight(-100))

    def test_invalid_tower_rejected(self):
        with self.assertRaises(ValueError):
            _tower(100.0, 9.19)
        with self.assertRaises(ValueError):
            _tower(45.4642, 9.19, mcc=99)


class TestMovement(unittest.TestCase):
    def _records(self):
        return [
            PositionRecord(_ts(10, 0), 45.4642, 9.19, source="gpx-test"),
            PositionRecord(_ts(10, 10), 45.4643, 9.1901, source="gpx-test"),
            PositionRecord(_ts(10, 20), 45.4643, 9.1901, source="gpx-test"),
            PositionRecord(_ts(10, 30), 45.4742, 9.20, source="gpx-test"),
        ]

    def test_basic_reconstruction(self):
        summary = reconstruct_movement(self._records(), **AUTH)
        self.assertEqual(summary.record_count, 4)
        self.assertEqual(summary.start, _ts(10, 0))
        self.assertEqual(summary.end, _ts(10, 30))
        self.assertAlmostEqual(summary.duration_minutes, 30.0)
        self.assertGreater(summary.total_distance_km, 0)
        self.assertEqual(len(summary.legs), 3)
        self.assertEqual(summary.anomalous_legs, 0)

    def test_stop_detected(self):
        records = [
            PositionRecord(_ts(10, 0), 45.4642, 9.19),
            PositionRecord(_ts(10, 15), 45.4642, 9.19),
            PositionRecord(_ts(10, 30), 45.4642, 9.19),
            PositionRecord(_ts(10, 45), 45.4742, 9.20),
        ]
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(len(summary.stops), 1)
        self.assertAlmostEqual(summary.stops[0].duration_minutes, 30.0)
        self.assertEqual(summary.stops[0].record_count, 3)

    def test_gap_detected_not_filled(self):
        records = [
            PositionRecord(_ts(10, 0), 45.4642, 9.19),
            PositionRecord(_ts(12, 0), 45.4742, 9.20),
        ]
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(len(summary.gaps), 1)
        self.assertAlmostEqual(summary.gaps[0].duration_minutes, 120.0)
        self.assertIn("assenza di dati", summary.warnings[0])

    def test_anomalous_speed_flagged(self):
        records = [
            PositionRecord(_ts(10, 0), 45.4642, 9.19),
            # ~480 km in 10 minuti: fisicamente implausibile.
            PositionRecord(_ts(10, 10), 41.9028, 12.4964),
        ]
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(summary.anomalous_legs, 1)
        self.assertTrue(summary.legs[0].anomalous_speed)
        self.assertGreater(summary.legs[0].speed_kmh, 300)

    def test_rejects_without_authorization(self):
        records = self._records()
        with self.assertRaises(ValueError):
            reconstruct_movement(records, authorized=False,
                                 case_ref="X", provenance="Y")
        with self.assertRaises(ValueError):
            reconstruct_movement(records, authorized=True,
                                 case_ref="", provenance="Y")
        with self.assertRaises(ValueError):
            reconstruct_movement([], **AUTH)

    def test_audit_log_recorded(self):
        audit = AuditLog()
        reconstruct_movement(self._records(), audit=audit,
                             actor="tester", **AUTH)
        self.assertEqual(len(audit), 1)
        self.assertIn("movement", audit.entries[0].action)

    def test_records_from_dicts(self):
        data = [
            {"timestamp": "2026-12-10T10:00:00+00:00",
             "latitude": 45.4642, "longitude": 9.19},
            {"timestamp": "2026-12-10T10:10:00+00:00",
             "latitude": 45.4742, "longitude": 9.20},
        ]
        records = records_from_dicts(data)
        self.assertEqual(len(records), 2)
        summary = reconstruct_movement(records, **AUTH)
        self.assertEqual(summary.record_count, 2)

    def test_no_inference_labels(self):
        # Le soste non hanno etichette (domicilio, lavoro, ...): solo
        # punto e durata. Il disclaimer nelle warnings può nominare le
        # inferenze vietate, ma i dati strutturati non ne contengono.
        summary = reconstruct_movement(self._records(), **AUTH)
        for stop in summary.stops:
            self.assertEqual(
                set(stop.to_dict()),
                {"start", "end", "duration_minutes", "latitude",
                 "longitude", "record_count", "reliability",
                 "reliability_label"},
            )


if __name__ == "__main__":
    unittest.main()
