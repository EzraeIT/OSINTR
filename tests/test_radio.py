"""Test per osintr.radio (cell.py e wifi.py). Solo stdlib, nessun network."""

from __future__ import annotations

import json
import unittest

from osintr.radio import (
    CellRecord,
    TerritorialContext,
    WifiRecord,
    analyze_coverage,
    analyze_radio_metadata,
    analyze_wifi_dataset,
    channel_distribution,
    compare_datasets,
    correlate_radio,
    export_csv,
    export_geojson,
    export_json,
    lookup_mcc_country,
    lookup_mnc_operator,
    render_geojson,
    score_data_quality,
    security_summary,
    validate_bssid,
    validate_channel,
    validate_cid,
    validate_coordinates,
    validate_cell_record,
    validate_lac,
    validate_mcc,
    validate_mnc,
    validate_security,
    validate_ssid,
    validate_tac,
    validate_wifi_record,
)


def _cell(**kwargs):
    base = {"mcc": 222, "mnc": 1, "cid": 12345, "lac": 100,
            "latitude": 45.4642, "longitude": 9.19, "radio": "LTE", "source": "dataset-test"}
    base.update(kwargs)
    return CellRecord(**base)


def _wifi(**kwargs):
    base = {"ssid": "TestNet", "channel": 6, "security": "WPA2",
            "band": "2.4 GHz", "bssid": "aa:bb:cc:dd:ee:ff", "source": "dataset-test"}
    base.update(kwargs)
    return WifiRecord(**base)


class TestCellValidation(unittest.TestCase):
    def test_mcc_valido_e_lookup_italia(self):
        self.assertEqual(validate_mcc(222), 222)
        self.assertEqual(lookup_mcc_country(222), "Italia")
        self.assertEqual(lookup_mcc_country(214), "Spagna")

    def test_mcc_non_valido(self):
        for bad in (99, 1000, 0, -1, "222", True, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_mcc(bad)  # type: ignore[arg-type]

    def test_mnc_e_lookup_operatore(self):
        self.assertEqual(validate_mnc(1), 1)
        self.assertEqual(lookup_mnc_operator(222, 1), "TIM")
        self.assertEqual(lookup_mnc_operator(310, 410), "AT&T")
        self.assertIsNone(lookup_mnc_operator(222, 999))

    def test_mnc_spagna_corretti_verifica_2026_12_10(self):
        # 214-01 è Vodafone (non Movistar), 214-05 è Movistar MVNO
        # (non Yoigo); Yoigo è 214-04. Fonti: Wikipedia "Mobile network
        # codes in ITU region 2xx (Europe)" e ITU-T E.212.
        self.assertEqual(lookup_mnc_operator(214, 1), "Vodafone Spagna")
        self.assertEqual(lookup_mnc_operator(214, 3), "Orange Spagna")
        self.assertEqual(lookup_mnc_operator(214, 4), "Yoigo")
        self.assertEqual(lookup_mnc_operator(214, 7), "Movistar")
        self.assertEqual(lookup_mnc_operator(214, 5), "Movistar (MVNO)")

    def test_mnc_non_valido(self):
        for bad in (1000, -5, "10"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_mnc(bad)  # type: ignore[arg-type]

    def test_cid_limiti_per_radio(self):
        self.assertEqual(validate_cid(65535, "GSM"), 65535)
        with self.assertRaises(ValueError):
            validate_cid(65536, "GSM")
        self.assertEqual(validate_cid(268435455, "LTE"), 268435455)
        with self.assertRaises(ValueError):
            validate_cid(-1)

    def test_lac_tac(self):
        self.assertEqual(validate_lac(0), 0)
        self.assertEqual(validate_tac(65535), 65535)
        with self.assertRaises(ValueError):
            validate_lac(65536)
        with self.assertRaises(ValueError):
            validate_tac(-1)

    def test_coordinate_valide_e_non_valide(self):
        self.assertEqual(validate_coordinates(45.0, 9.0), (45.0, 9.0))
        for lat, lon in ((91, 0), (-91, 0), (0, 181), (0, -181)):
            with self.assertRaises(ValueError, msg=f"{lat},{lon}"):
                validate_coordinates(lat, lon)
        with self.assertRaises(ValueError):
            validate_coordinates(float("nan"), 0)

    def test_validate_cell_record_valido(self):
        result = validate_cell_record(_cell())
        self.assertTrue(result.valid)
        self.assertEqual(result.country, "Italia")
        self.assertEqual(result.operator, "TIM")
        self.assertEqual(result.errors, ())

    def test_validate_cell_record_errori_raccolti(self):
        result = validate_cell_record(_cell(mcc=99, latitude=100.0, radio="5G"))
        self.assertFalse(result.valid)
        self.assertGreaterEqual(len(result.errors), 2)

    def test_validate_cell_record_coordinate_scompagnate(self):
        result = validate_cell_record(_cell(latitude=None))
        self.assertFalse(result.valid)
        self.assertTrue(any("latitudine" in e for e in result.errors))


class TestCoverageAnalysis(unittest.TestCase):
    def test_analyze_coverage_statistiche(self):
        records = [_cell(), _cell(cid=2, mcc=214, mnc=1, radio="NR"),
                   _cell(cid=3, latitude=None, longitude=None)]
        stats = analyze_coverage(records)
        self.assertEqual(stats.total, 3)
        self.assertEqual(stats.valid, 3)
        self.assertEqual(stats.with_coordinates, 2)
        self.assertEqual(stats.without_coordinates, 1)
        self.assertEqual(stats.by_country.get("Italia"), 2)
        self.assertEqual(stats.by_country.get("Spagna"), 1)
        self.assertIsNotNone(stats.bbox)

    def test_analyze_coverage_duplicati_e_invalidi(self):
        records = [_cell(), _cell(), _cell(mcc=99)]
        stats = analyze_coverage(records)
        self.assertEqual(stats.duplicate_cell_ids, 1)
        self.assertEqual(stats.invalid, 1)

    def test_analyze_coverage_input_non_valido(self):
        with self.assertRaises(ValueError):
            analyze_coverage("non una lista")  # type: ignore[arg-type]

    def test_compare_datasets(self):
        old = [_cell(), _cell(cid=9)]
        new = [_cell(latitude=46.0), _cell(cid=10)]
        comp = compare_datasets(old, new)
        self.assertEqual(comp.added, ("222-1-10",))
        self.assertEqual(comp.removed, ("222-1-9",))
        self.assertEqual(comp.changed, ("222-1-12345",))
        self.assertEqual(comp.unchanged, 0)

    def test_compare_datasets_input_non_valido(self):
        with self.assertRaises(ValueError):
            compare_datasets([], "x")  # type: ignore[arg-type]

    def test_analyze_radio_metadata(self):
        meta = analyze_radio_metadata([_cell(), _cell(cid=2, tac=55, lac=None)])
        self.assertEqual(meta["total"], 2)
        self.assertEqual(meta["by_radio"], {"LTE": 2})
        self.assertEqual(meta["tac_without_lac"], 1)
        self.assertAlmostEqual(meta["field_completeness"]["source"], 1.0)

    def test_analyze_radio_metadata_vuoto(self):
        with self.assertRaises(ValueError):
            analyze_radio_metadata([])


class TestGeojsonAndQuality(unittest.TestCase):
    def test_render_geojson(self):
        geo = render_geojson([_cell(), _cell(cid=2)])
        self.assertEqual(geo["type"], "FeatureCollection")
        self.assertEqual(len(geo["features"]), 2)
        feature = geo["features"][0]
        self.assertEqual(feature["geometry"]["coordinates"], [9.19, 45.4642])
        self.assertEqual(feature["properties"]["operator"], "TIM")

    def test_render_geojson_senza_coordinate_sollega(self):
        with self.assertRaises(ValueError):
            render_geojson([_cell(latitude=None, longitude=None)])
        geo = render_geojson([_cell(latitude=None, longitude=None)], skip_invalid=True)
        self.assertEqual(geo["features"], [])

    def test_render_geojson_coordinate_non_valide(self):
        with self.assertRaises(ValueError):
            render_geojson([_cell(latitude=200.0)])

    def test_score_data_quality(self):
        score = score_data_quality([_cell(), _cell(cid=2)], declared_radius_m=500)
        self.assertGreater(score.total, 80)
        self.assertEqual(score.declared_precision, 80.0)
        self.assertEqual(score.notes, ())

    def test_score_data_quality_senza_raggio(self):
        score = score_data_quality([_cell()])
        self.assertEqual(score.declared_precision, 50.0)
        self.assertTrue(any("non fornita" in n for n in score.notes))

    def test_score_data_quality_input_non_valido(self):
        with self.assertRaises(ValueError):
            score_data_quality([])
        with self.assertRaises(ValueError):
            score_data_quality([_cell()], declared_radius_m=-5)

    def test_export_json_csv_geojson(self):
        records = [_cell()]
        data = json.loads(export_json(records))
        self.assertEqual(data[0]["mcc"], 222)
        csv_text = export_csv(records)
        self.assertIn("mcc,mnc,cid", csv_text)
        self.assertIn("222,1,12345", csv_text)
        geo = json.loads(export_geojson(records))
        self.assertEqual(geo["type"], "FeatureCollection")
        with self.assertRaises(ValueError):
            export_json("x")  # type: ignore[arg-type]


class TestWifi(unittest.TestCase):
    def test_validate_ssid(self):
        self.assertEqual(validate_ssid("Casa"), "Casa")
        self.assertEqual(validate_ssid(""), "")  # SSID nascosto
        with self.assertRaises(ValueError):
            validate_ssid("x" * 33)
        with self.assertRaises(ValueError):
            validate_ssid(123)  # type: ignore[arg-type]

    def test_validate_bssid(self):
        self.assertEqual(validate_bssid("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(validate_bssid(""), "")
        for bad in ("aa:bb:cc", "gg:bb:cc:dd:ee:ff", "aabbccddeeff"):
            with self.assertRaises(ValueError, msg=bad):
                validate_bssid(bad)

    def test_validate_channel(self):
        self.assertEqual(validate_channel(6, "2.4 GHz"), 6)
        self.assertEqual(validate_channel(36, "5 GHz"), 36)
        with self.assertRaises(ValueError):
            validate_channel(14, "2.4 GHz")  # canale 14 non UE
        with self.assertRaises(ValueError):
            validate_channel(1, "5 GHz")
        with self.assertRaises(ValueError):
            validate_channel(6, "7 GHz")

    def test_validate_security(self):
        self.assertEqual(validate_security("wpa2"), "WPA2")
        self.assertEqual(validate_security("WPA3-Enterprise"), "WPA3-ENTERPRISE")
        with self.assertRaises(ValueError):
            validate_security("WPA9")

    def test_validate_wifi_record(self):
        self.assertEqual(validate_wifi_record(_wifi()), ())
        errors = validate_wifi_record(_wifi(channel=99, security="WPA9"))
        self.assertGreaterEqual(len(errors), 2)

    def test_analyze_wifi_dataset(self):
        records = [_wifi(), _wifi(ssid="Aperta", channel=1, security="OPEN", bssid=""),
                   _wifi(ssid="", channel=36, band="5 GHz", security="WPA3", bssid="11:22:33:44:55:66")]
        analysis = analyze_wifi_dataset(records)
        self.assertEqual(analysis.total, 3)
        self.assertEqual(analysis.by_security["OPEN"], 1)
        self.assertAlmostEqual(analysis.open_share, 1 / 3, places=3)
        self.assertEqual(analysis.hidden_ssid, 1)
        self.assertEqual(analysis.distinct_bssids, 2)

    def test_analyze_wifi_dataset_non_valido(self):
        with self.assertRaises(ValueError):
            analyze_wifi_dataset([])
        with self.assertRaises(ValueError):
            analyze_wifi_dataset([_wifi(channel=99)])

    def test_security_summary(self):
        summary = security_summary([_wifi(security="OPEN"), _wifi(security="WEP")])
        self.assertEqual(summary["weak_count"], 2)
        self.assertEqual(summary["weak_share"], 1.0)

    def test_channel_distribution(self):
        dist = channel_distribution([_wifi(), _wifi(channel=11), _wifi(channel=36, band="5 GHz")])
        self.assertEqual(dist["2.4 GHz"], {6: 1, 11: 1})
        self.assertEqual(dist["5 GHz"], {36: 1})

    def test_correlate_radio_stime_separate(self):
        ctx = TerritorialContext(name="Elche", area_km2=100.0)
        corr = correlate_radio([_wifi(), _wifi()], ctx, cell_count=10)
        self.assertEqual(corr.observed["wifi_access_points"], 2)
        self.assertEqual(corr.observed["cell_records_declared"], 10)
        estimate = corr.estimates["access_points_per_km2"]
        self.assertEqual(estimate["kind"], "estimate")
        self.assertAlmostEqual(estimate["value"], 0.12)

    def test_correlate_radio_senza_area(self):
        corr = correlate_radio([_wifi()], TerritorialContext(name="X"))
        self.assertEqual(corr.estimates, {})
        self.assertTrue(any("densita" in w for w in corr.warnings))

    def test_correlate_radio_input_non_valido(self):
        with self.assertRaises(ValueError):
            correlate_radio([_wifi()], TerritorialContext(name=""))
        with self.assertRaises(ValueError):
            correlate_radio([_wifi()], TerritorialContext(name="X"), cell_count=-1)


if __name__ == "__main__":
    unittest.main()
