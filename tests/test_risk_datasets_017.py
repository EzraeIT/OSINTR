"""v0.17 parte A: dataset locale frodi/sanzioni validato e prudente.

Solo dati sintetici ("Esempio..."), nessuna lista reale, nessuna rete:
l'update da URL usa un opener finto iniettato.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from osintr.analysis.risk_datasets import (
    OFFICIAL_SOURCES,
    SCHEMA_VERSION,
    RiskDataset,
    RiskDatasetError,
    check_name,
    export_csv,
    export_file,
    export_json,
    import_file,
    load_dataset,
    normalize_name,
    official_sources,
    parse_csv,
    parse_json,
    save_dataset,
    update_from_file,
    update_from_url,
    validate_dataset,
    validate_entry,
)


def entry_dict(**overrides):
    data = {
        "name": "Esempio Trading S.r.l.",
        "aliases": ["Esempio Trading"],
        "entity_type": "organizzazione",
        "category": "sanzioni",
        "source_id": "ofac-sdn",
        "source_entry_id": "1001",
        "source_url": "https://example.org/ofac-sdn",
        "retrieved_at": "2026-12-14",
        "confidence": 0.95,
        "identifiers": [
            {"type": "registration_number", "value": "IT123456", "country": "IT"}
        ],
        "countries": ["IT"],
        "program": "Programma di esempio",
        "listing_date": "2026-01-15",
        "status": "attivo",
    }
    data.update(overrides)
    return data


def person_dict(**overrides):
    data = entry_dict(
        name="Mario Rossi",
        aliases=[],
        entity_type="persona",
        source_id="eu-fsf",
        source_entry_id="2001",
        source_url="https://example.org/eu-fsf",
        identifiers=[],
        date_of_birth="1980-01-01",
        countries=["IT"],
    )
    data.update(overrides)
    return data


class TestValidation(unittest.TestCase):
    def test_valid_entry_normalized(self):
        entry = validate_entry(entry_dict(confidence="alta"))
        self.assertEqual(entry.confidence, 0.9)
        self.assertEqual(entry.retrieved_at, "2026-12-14T00:00:00+00:00")
        self.assertEqual(entry.listing_date, "2026-01-15")
        self.assertEqual(entry.key, ("ofac-sdn", "id:1001"))

    def test_invalid_entries_rejected_in_italian(self):
        cases = [
            ({"name": ""}, "name obbligatorio"),
            ({"entity_type": "alieno"}, "entity_type"),
            ({"category": "sospetto"}, "category"),
            ({"source_id": "OFAC SDN!"}, "source_id non valido"),
            ({"source_url": ""}, "source_url obbligatoria"),
            ({"source_url": "http://example.org/x"}, "https"),
            ({"source_url": "https://user:pw@example.org/x"}, "credenziali"),
            ({"retrieved_at": "ieri"}, "retrieved_at"),
            ({"retrieved_at": "2999-01-01"}, "futuro"),
            ({"confidence": 1.5}, "confidence"),
            ({"confidence": None}, "confidence"),
            ({"status": "forse"}, "status"),
            ({"countries": ["Italia"]}, "ISO alpha-2"),
            ({"identifiers": [{"type": "lei", "value": "con spazi"}]}, "senza spazi"),
            ({"campo_inventato": 1}, "campo sconosciuto"),
        ]
        for overrides, fragment in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(RiskDatasetError) as ctx:
                    validate_entry(entry_dict(**overrides))
                self.assertIn(fragment, str(ctx.exception))

    def test_source_must_be_declared_or_official(self):
        dataset = validate_dataset({"entries": [entry_dict()]})
        self.assertEqual([s.id for s in dataset.sources], ["ofac-sdn"])
        self.assertIn("OFAC", dataset.sources[0].publisher)

        with self.assertRaises(RiskDatasetError) as ctx:
            validate_dataset({"entries": [entry_dict(source_id="lista-mia")]})
        self.assertIn("non dichiarato", str(ctx.exception))

        custom = validate_dataset(
            {
                "sources": [
                    {
                        "id": "lista-mia",
                        "name": "Avvisi ente di esempio",
                        "publisher": "Ente di esempio",
                        "url": "https://example.org/avvisi",
                        "sha256": "a" * 64,
                    }
                ],
                "entries": [entry_dict(source_id="lista-mia")],
            }
        )
        self.assertEqual(custom.sources[0].sha256, "a" * 64)

    def test_auto_download_source_rejected(self):
        with self.assertRaises(RiskDatasetError) as ctx:
            validate_dataset(
                {
                    "sources": [
                        {
                            "id": "x-fonte",
                            "name": "X",
                            "publisher": "Y",
                            "url": "https://example.org",
                            "auto_download": True,
                        }
                    ],
                    "entries": [],
                }
            )
        self.assertIn("auto_download non ammesso", str(ctx.exception))

    def test_schema_version_duplicates_conflicts(self):
        with self.assertRaises(RiskDatasetError):
            validate_dataset({"schema_version": 99, "entries": []})
        with self.assertRaises(RiskDatasetError):
            validate_dataset({"schema_version": 1, "entries": [], "extra": 1})
        dataset = validate_dataset({"entries": [entry_dict(), entry_dict()]})
        self.assertEqual(len(dataset), 1)
        with self.assertRaises(RiskDatasetError) as ctx:
            validate_dataset(
                {"entries": [entry_dict(), entry_dict(confidence=0.5)]}
            )
        self.assertIn("duplicato in conflitto", str(ctx.exception))

    def test_official_sources_declared_never_auto_downloaded(self):
        ids = [source.id for source in OFFICIAL_SOURCES]
        self.assertEqual(
            ids,
            [
                "ofac-sdn",
                "ofac-consolidated",
                "eu-fsf",
                "uk-sanctions-list",
                "un-sc-consolidated",
            ],
        )
        for source in OFFICIAL_SOURCES:
            self.assertFalse(source.auto_download)
            self.assertTrue(source.url.startswith("https://"))
            self.assertIn("convertire", source.format)
        uk = next(s for s in official_sources() if s["id"] == "uk-sanctions-list")
        self.assertIn("28 gennaio 2026", uk["note"])
        self.assertIn("OFSI Consolidated List", uk["note"])


class TestMatching(unittest.TestCase):
    def setUp(self):
        self.dataset = validate_dataset(
            {
                "updated_at": "2026-12-14T00:00:00+00:00",
                "entries": [
                    entry_dict(),
                    person_dict(),
                    person_dict(
                        source_id="uk-sanctions-list",
                        source_entry_id="3001",
                        source_url="https://example.org/uk",
                        date_of_birth="1990-05-05",
                    ),
                    entry_dict(
                        name="Societe Exemple SA",
                        aliases=[],
                        source_id="eu-fsf",
                        source_entry_id="2002",
                        source_url="https://example.org/eu-fsf",
                        identifiers=[],
                        countries=["FR"],
                    ),
                ],
            }
        )
        self.now = datetime(2026, 12, 14, tzinfo=timezone.utc)

    def test_exact_name_single(self):
        report = self.dataset.match("Societe Exemple SA", now=self.now)
        self.assertEqual(report.outcome, "corrispondenza_esatta")
        self.assertTrue(report.matches[0].homonymy_warning)
        self.assertIn("non attribuisce", report.warnings[0])

    def test_normalized_accents_legal_form_and_word_order(self):
        self.assertEqual(normalize_name("Esempio Trading S.r.l."), "esempio trading")
        self.assertEqual(normalize_name("Société Exemple"), "societe exemple")
        self.assertEqual(normalize_name("Spółka Żaba"), "spolka zaba")
        report = self.dataset.match("ESEMPIO TRADING", now=self.now)
        self.assertEqual(report.outcome, "corrispondenza_esatta")  # alias esatto
        report = self.dataset.match("Trading Esempio", now=self.now)
        self.assertEqual(report.outcome, "corrispondenza_normalizzata")

    def test_homonymy_multiple_entries_never_picks_one(self):
        report = self.dataset.match("Mario Rossi", now=self.now)
        self.assertEqual(report.outcome, "possibile_omonimia")
        self.assertEqual(len(report.matches), 2)
        self.assertTrue(any("non sceglierne una" in w for w in report.warnings))

    def test_dob_corroboration_and_conflict(self):
        report = self.dataset.match(
            "Mario Rossi", date_of_birth="1980-01-01", now=self.now
        )
        by_source = {m.entry.source_id: m for m in report.matches}
        self.assertIn(
            "data di nascita coerente", by_source["eu-fsf"].corroboration
        )
        self.assertTrue(
            any("probabile omonimo" in c for c in by_source["uk-sanctions-list"].conflicts)
        )

    def test_identifier_exact_strong_but_checked(self):
        report = self.dataset.match(
            "Nome Diverso",
            identifiers=[
                {"type": "registration_number", "value": "it-123456", "country": "IT"}
            ],
            now=self.now,
        )
        self.assertEqual(report.outcome, "corrispondenza_identificativo")
        self.assertEqual(report.matches[0].match_type, "identifier_exact")
        self.assertTrue(
            any("nome cercato diverso" in c for c in report.matches[0].conflicts)
        )

    def test_no_fuzzy_no_partial(self):
        for query in ("Esempio Tradng", "Esempio", "Mario Ross", "Rossi"):
            with self.subTest(query=query):
                report = self.dataset.match(query, now=self.now)
                self.assertEqual(report.outcome, "nessuna_corrispondenza")
                self.assertEqual(report.matches, ())

    def test_empty_and_stale_dataset_warnings(self):
        report = RiskDataset().match("Mario Rossi", now=self.now)
        self.assertEqual(report.outcome, "nessuna_corrispondenza")
        self.assertTrue(any("dataset locale vuoto" in w for w in report.warnings))

        stale = validate_dataset(
            {"updated_at": "2026-01-01T00:00:00+00:00", "entries": [entry_dict()]}
        )
        report = stale.match("Esempio Trading", now=self.now)
        self.assertTrue(any("copia vecchia" in w for w in report.warnings))

    def test_removed_entries_excluded_by_default(self):
        dataset = validate_dataset(
            {"entries": [entry_dict(status="rimosso")]}
        )
        self.assertEqual(
            dataset.match("Esempio Trading", now=self.now).outcome,
            "nessuna_corrispondenza",
        )
        report = dataset.match(
            "Esempio Trading", include_removed=True, now=self.now
        )
        self.assertEqual(len(report.matches), 1)
        self.assertTrue(
            any("rimossa" in c for c in report.matches[0].conflicts)
        )

    def test_list_entries_filters(self):
        rows = self.dataset.list_entries(category="sanzioni", query="rossi")
        self.assertEqual(len(rows), 2)
        rows = self.dataset.list_entries(source_id="ofac-sdn")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.dataset.stats()["total"], 4)


class TestPersistenceAndExchange(unittest.TestCase):
    def test_save_load_atomic_0600(self):
        dataset = validate_dataset({"entries": [entry_dict(), person_dict()]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "risk.json"
            saved = save_dataset(dataset, path)
            self.assertEqual(saved, path)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            loaded = load_dataset(path)
            self.assertEqual(len(loaded), 2)
            self.assertTrue(loaded.updated_at)
            # Nessun file temporaneo residuo.
            self.assertEqual([p.name for p in path.parent.iterdir()], ["risk.json"])

    def test_load_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "assente.json"
            self.assertEqual(len(load_dataset(missing)), 0)
            with self.assertRaises(RiskDatasetError):
                load_dataset(missing, missing_ok=False)
            bad = Path(tmp) / "bad.json"
            bad.write_text("{non json", encoding="utf-8")
            with self.assertRaises(RiskDatasetError):
                load_dataset(bad)

    def test_json_csv_roundtrip(self):
        dataset = validate_dataset({"entries": [entry_dict(), person_dict()]})
        self.assertEqual(len(parse_json(export_json(dataset))), 2)
        csv_text = export_csv(dataset)
        self.assertIn("registration_number=IT123456@IT", csv_text)
        reparsed = parse_csv(csv_text)
        self.assertEqual(len(reparsed), 2)
        entry = next(e for e in reparsed.entries if e.source_id == "ofac-sdn")
        self.assertEqual(entry.aliases, ("Esempio Trading",))
        self.assertEqual(entry.identifiers[0].country, "IT")

    def test_csv_unknown_column_and_missing_confidence(self):
        with self.assertRaises(RiskDatasetError):
            parse_csv("name,colonna_inventata\nX,1\n")
        header = (
            "name,entity_type,category,source_id,source_url,"
            "retrieved_at,confidence\n"
        )
        row = (
            "Esempio,organizzazione,sanzioni,ofac-sdn,"
            "https://example.org,2026-12-14,\n"
        )
        with self.assertRaises(RiskDatasetError) as ctx:
            parse_csv(header + row)
        self.assertIn("confidence obbligatoria", str(ctx.exception))

    def test_import_export_file(self):
        dataset = validate_dataset({"entries": [entry_dict()]})
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "out.csv"
            export_file(dataset, csv_path)
            self.assertEqual(len(import_file(csv_path)), 1)
            with self.assertRaises(RiskDatasetError):
                export_file(dataset, Path(tmp) / "out.xml")
            with self.assertRaises(RiskDatasetError):
                import_file(Path(tmp) / "assente.json")


class TestUpdate(unittest.TestCase):
    def test_update_from_file_merge_conflict_and_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = Path(tmp) / "risk.json"
            first = Path(tmp) / "first.json"
            first.write_text(
                json.dumps({"entries": [entry_dict(), person_dict()]}),
                encoding="utf-8",
            )
            result = update_from_file(first, dataset_path)
            self.assertEqual((result.added, result.removed), (2, 0))
            self.assertEqual(
                result.sha256,
                hashlib.sha256(first.read_bytes()).hexdigest(),
            )

            second = Path(tmp) / "second.json"
            second.write_text(
                json.dumps(
                    {
                        "entries": [
                            entry_dict(confidence=0.5),  # conflitto stessa chiave
                            person_dict(
                                source_entry_id="2009", name="Luigi Verdi"
                            ),
                        ]
                    }
                ),
                encoding="utf-8",
            )
            result = update_from_file(second, dataset_path)
            self.assertEqual(result.added, 1)
            self.assertEqual(len(result.conflicts), 1)
            self.assertEqual(
                result.conflicts[0].resolution, "kept_existing"
            )  # confidenza esistente piu' alta
            self.assertEqual(len(load_dataset(dataset_path)), 3)

            # Replace: la lista completa nuova propaga le rimozioni.
            third = Path(tmp) / "third.json"
            third.write_text(
                json.dumps({"entries": [entry_dict()]}), encoding="utf-8"
            )
            result = update_from_file(third, dataset_path, mode="replace")
            self.assertEqual(result.removed, 2)
            self.assertEqual(len(load_dataset(dataset_path)), 1)

    def test_update_invalid_file_leaves_dataset_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = Path(tmp) / "risk.json"
            save_dataset(validate_dataset({"entries": [entry_dict()]}), dataset_path)
            before = dataset_path.read_bytes()
            bad = Path(tmp) / "bad.json"
            bad.write_text(
                json.dumps({"entries": [entry_dict(confidence=9)]}),
                encoding="utf-8",
            )
            with self.assertRaises(RiskDatasetError):
                update_from_file(bad, dataset_path)
            self.assertEqual(dataset_path.read_bytes(), before)

    def test_update_from_url_explicit_https_hash(self):
        payload = json.dumps({"entries": [entry_dict()]}).encode()
        digest = hashlib.sha256(payload).hexdigest()

        class FakeResponse(io.BytesIO):
            def geturl(self):
                return "https://example.org/risk.json"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        calls = []

        def opener(request, timeout=None):
            calls.append(request.full_url)
            return FakeResponse(payload)

        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = Path(tmp) / "risk.json"
            result = update_from_url(
                "https://example.org/risk.json",
                dataset_path,
                expected_sha256=digest,
                opener=opener,
            )
            self.assertEqual(result.added, 1)
            self.assertEqual(result.sha256, digest)
            self.assertEqual(calls, ["https://example.org/risk.json"])

            with self.assertRaises(RiskDatasetError) as ctx:
                update_from_url(
                    "https://example.org/risk.json",
                    dataset_path,
                    expected_sha256="0" * 64,
                    opener=opener,
                )
            self.assertIn("hash SHA-256", str(ctx.exception))
            # Dataset intatto dopo hash sbagliato.
            self.assertEqual(len(load_dataset(dataset_path)), 1)

    def test_update_from_url_rejects_unsafe(self):
        for url in (
            "http://example.org/risk.json",
            "https://user:pw@example.org/risk.json",
            "https://localhost/risk.json",
            "https://127.0.0.1/risk.json",
            "https://192.168.1.10/risk.json",
        ):
            with self.subTest(url=url):
                with self.assertRaises(RiskDatasetError):
                    update_from_url(url, opener=lambda *a, **k: None)
        with self.assertRaises(RiskDatasetError):
            update_from_url(
                "https://example.org/risk.json",
                expected_sha256="non-un-hash",
                opener=lambda *a, **k: None,
            )

    def test_check_name_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = Path(tmp) / "risk.json"
            save_dataset(validate_dataset({"entries": [entry_dict()]}), dataset_path)
            report = check_name("Esempio Trading", dataset_path)
            self.assertEqual(report.outcome, "corrispondenza_esatta")
            self.assertEqual(SCHEMA_VERSION, 1)


if __name__ == "__main__":
    unittest.main()
