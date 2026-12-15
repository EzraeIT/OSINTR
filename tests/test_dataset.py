"""Test per osintr.dataset.processing. Solo stdlib, nessun network."""

from __future__ import annotations

import json
import unittest

from osintr.dataset.processing import (
    DataLineage,
    attribute_sources,
    dataset_statistics,
    deduplicate_dataset,
    detect_anomalies,
    export_dataset_csv,
    export_dataset_json,
    export_dataset_xml,
    merge_datasets,
    resolve_conflicts,
    transform_dataset,
    validate_schema,
)

RECORDS = [
    {"id": 1, "name": "Acme", "amount": 100, "updated_at": "2026-01-01"},
    {"id": 2, "name": "Beta", "amount": 200, "updated_at": "2026-01-02"},
    {"id": 3, "name": "Gamma", "amount": 150, "updated_at": "2026-01-03"},
]


class TestSchema(unittest.TestCase):
    def test_valid(self):
        out = validate_schema(RECORDS, {"id": "int", "name": {"type": "str", "required": True}})
        self.assertTrue(out["valid"])

    def test_wrong_type(self):
        out = validate_schema([{"id": "x"}], {"id": "int"})
        self.assertFalse(out["valid"])

    def test_missing_required(self):
        out = validate_schema([{"id": 1}], {"name": {"type": "str", "required": True}})
        self.assertFalse(out["valid"])

    def test_empty_records(self):
        with self.assertRaises(ValueError):
            validate_schema([], {"id": "int"})

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            validate_schema(RECORDS, {"id": "uuid"})


class TestDedupTransform(unittest.TestCase):
    def test_dedup(self):
        out = deduplicate_dataset(RECORDS + [dict(RECORDS[0])], keys=["id"])
        self.assertEqual(len(out), 3)

    def test_dedup_missing_key(self):
        with self.assertRaises(ValueError):
            deduplicate_dataset([{"x": 1}], keys=["id"])

    def test_transform_rename_and_apply(self):
        out = transform_dataset(RECORDS, rename={"name": "label"},
                                transforms={"amount": lambda v: v * 2}, drop=["updated_at"])
        self.assertEqual(out[0]["label"], "Acme")
        self.assertEqual(out[0]["amount"], 200)
        self.assertNotIn("updated_at", out[0])

    def test_transform_failure(self):
        with self.assertRaises(ValueError):
            transform_dataset(RECORDS, transforms={"amount": lambda v: 1 / 0})

    def test_transform_empty(self):
        with self.assertRaises(ValueError):
            transform_dataset([])


class TestMergeConflicts(unittest.TestCase):
    def test_merge_left_wins(self):
        out = merge_datasets(RECORDS[:1], [{"id": 1, "name": "Altro", "extra": 1}], key="id")
        self.assertEqual(out[0]["name"], "Acme")
        self.assertEqual(len(out), 1)

    def test_merge_right_wins(self):
        out = merge_datasets(RECORDS[:1], [{"id": 1, "name": "Altro"}], key="id", strategy="right")
        self.assertEqual(out[0]["name"], "Altro")

    def test_merge_new_key_added(self):
        out = merge_datasets(RECORDS[:1], [{"id": 9, "name": "Nuovo"}], key="id")
        self.assertEqual(len(out), 2)

    def test_merge_bad_strategy(self):
        with self.assertRaises(ValueError):
            merge_datasets(RECORDS, RECORDS, key="id", strategy="x")

    def test_resolve_most_recent(self):
        out = resolve_conflicts({1: [{"id": 1, "v": "vecchio", "updated_at": "2026-01-01"},
                                    {"id": 1, "v": "nuovo", "updated_at": "2026-01-05"}]})
        self.assertEqual(out[1]["v"], "nuovo")

    def test_resolve_first(self):
        out = resolve_conflicts({1: [{"v": "a"}, {"v": "b"}]}, strategy="first")
        self.assertEqual(out[1]["v"], "a")

    def test_resolve_most_common(self):
        out = resolve_conflicts({1: [{"v": "a"}, {"v": "a"}, {"v": "b"}]}, strategy="most_common")
        self.assertEqual(out[1]["v"], "a")

    def test_resolve_bad_strategy(self):
        with self.assertRaises(ValueError):
            resolve_conflicts({1: [{"v": "a"}]}, strategy="x")


class TestExportStatsAnomalies(unittest.TestCase):
    def test_export_csv_json_xml(self):
        self.assertIn("id,name", export_dataset_csv(RECORDS))
        self.assertEqual(json.loads(export_dataset_json(RECORDS))[0]["id"], 1)
        xml = export_dataset_xml(RECORDS)
        self.assertIn("<dataset>", xml)
        self.assertIn("<name>Acme</name>", xml)

    def test_export_empty(self):
        with self.assertRaises(ValueError):
            export_dataset_csv([])

    def test_export_xml_bad_root(self):
        with self.assertRaises(ValueError):
            export_dataset_xml(RECORDS, root="bad root")

    def test_statistics(self):
        out = dataset_statistics(RECORDS)
        self.assertEqual(out["record_count"], 3)
        self.assertEqual(out["numeric"]["amount"]["mean"], 150.0)
        self.assertEqual(out["numeric"]["amount"]["max"], 200)

    def test_anomalies_zscore(self):
        records = [{"v": 10}, {"v": 11}, {"v": 10}, {"v": 12}, {"v": 11},
                   {"v": 10}, {"v": 11}, {"v": 10}, {"v": 1000}]
        out = detect_anomalies(records, "v", threshold=2.0)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["value"], 1000)

    def test_anomalies_iqr(self):
        records = [{"v": v} for v in (10, 11, 10, 12, 11, 10, 11, 10, 500)]
        out = detect_anomalies(records, "v", method="iqr")
        self.assertEqual(len(out), 1)

    def test_anomalies_too_few(self):
        with self.assertRaises(ValueError):
            detect_anomalies([{"v": 1}], "v")

    def test_anomalies_bad_method(self):
        with self.assertRaises(ValueError):
            detect_anomalies(RECORDS, "amount", method="x")


class TestAttributionLineage(unittest.TestCase):
    def test_attribute_sources(self):
        out = attribute_sources(RECORDS, "fonte-a")
        self.assertTrue(all(r["_source"] == "fonte-a" for r in out))

    def test_attribute_preserves_existing(self):
        out = attribute_sources([{"_source": "orig", "id": 1}], "nuova")
        self.assertEqual(out[0]["_source"], "orig")

    def test_attribute_empty_source(self):
        with self.assertRaises(ValueError):
            attribute_sources(RECORDS, " ")

    def test_lineage(self):
        lin = DataLineage("clienti")
        lin.record("import", source="csv", detail="100 righe")
        lin.record("dedup")
        d = lin.to_dict()
        self.assertEqual(d["step_count"], 2)
        self.assertEqual(d["steps"][0]["operation"], "import")

    def test_lineage_empty_name(self):
        with self.assertRaises(ValueError):
            DataLineage(" ")

    def test_lineage_empty_operation(self):
        with self.assertRaises(ValueError):
            DataLineage("x").record(" ")


if __name__ == "__main__":
    unittest.main()
