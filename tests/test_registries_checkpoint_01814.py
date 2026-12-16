"""v0.18.14: registro EE e checkpoint pivot validato. Solo sintetici."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from osintr.persistence.json_store import write_json_atomic
from osintr.persistence.pivot_checkpoint import (
    clear_pivot_checkpoint,
    execution_fingerprint,
    load_pivot_checkpoint,
    save_pivot_checkpoint,
)
from osintr.sources.country_registries import (
    CountryRegistriesConfig,
    CountryRegistriesSource,
    IdentifierError,
    normalize_identifier,
)
from osintr.testing.fakes import FakeResponse
from osintr.use_cases.pivot import entity_key

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


class FakeHttp:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status
        self.calls = []

    def get(self, url, headers=None, params=None):
        self.calls.append(url)
        body = json.dumps(self.payload).encode()
        return FakeResponse(url, self.status, {}, body, [], error="")


EE_PAYLOAD = {
    "status": "OK",
    "data": [
        {
            "company_id": 2000000001,
            "reg_code": 12345678,
            "name": "Qzx Alfa AS",
            "historical_names": ["Qzx Vana AS"],
            "status": "R",
            "legal_address": "Harju maakond, Tallinn, Naide tn 1",
            "zip_code": "10111",
            "legal_form": "1",
            "url": "https://ariregister.rik.ee/eng/company/12345678/Qzx-Alfa-AS",
        },
        {
            "company_id": 2000000002,
            "reg_code": 87654321,
            "name": "Qzx Alfa Filiaal",
            "historical_names": [],
            "status": "L",
            "legal_address": "Tartu, Naide tn 2",
            "zip_code": "50001",
            "legal_form": "10",
            "url": "https://ariregister.rik.ee/eng/company/87654321/Qzx",
        },
    ],
}


def ee_source(payload, status=200):
    http = FakeHttp(payload, status)
    source = CountryRegistriesSource(
        http, CountryRegistriesConfig(now=lambda: NOW)
    )
    return source, http


class TestEstoniaRegistry(unittest.TestCase):
    def test_identificativo_ee(self):
        self.assertEqual(normalize_identifier("EE", "12345678"), "12345678")
        self.assertEqual(normalize_identifier("EE", "EE12345678"), "12345678")
        with self.assertRaises(IdentifierError):
            normalize_identifier("EE", "1234567")

    def test_lookup_solo_codice_esatto(self):
        source, http = ee_source(EE_PAYLOAD)
        result = source.lookup("EE", "12345678")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["trovati"], 1)
        entity = result.data["risultati"][0]
        self.assertEqual(entity["nome"], "Qzx Alfa AS")
        self.assertEqual(entity["nomi_alternativi"], ["Qzx Vana AS"])
        self.assertEqual(entity["stato_normalizzato"], "attivo")
        self.assertIn("autocomplete?q=12345678", http.calls[0])

    def test_lookup_codice_assente_lista_non_vuota(self):
        # La ricerca restituisce candidati simili: nessuno esatto = zero.
        source, _ = ee_source(EE_PAYLOAD)
        result = source.lookup("EE", "11111111")
        self.assertEqual(result.data["trovati"], 0)
        self.assertTrue(
            any("assenza dal registro" in w for w in result.data["avvertenze"])
        )

    def test_ricerca_nome_limite_e_stato_grezzo(self):
        source, _ = ee_source(EE_PAYLOAD)
        result = source.search_name("EE", "Qzx Alfa", limit=1)
        self.assertEqual(result.data["trovati"], 1)
        self.assertTrue(result.data["troncato"])
        full = source.search_name("EE", "Qzx Alfa", limit=5)
        # Stato L non interpretato senza tabella ufficiale.
        self.assertEqual(
            full.data["risultati"][1]["stato_normalizzato"], "sconosciuto"
        )
        self.assertEqual(full.data["risultati"][1]["stato_registro"], "L")

    def test_formato_inatteso_errore_non_assenza(self):
        source, _ = ee_source({"status": "OK"})
        result = source.lookup("EE", "12345678")
        self.assertEqual(result.status.status, "error")


class TestPivotCheckpoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.checkpoint = self.out / "pivot_checkpoint_qzx.json"
        self.fingerprint = execution_fingerprint(
            {"seeds": ["qzx.example"], "depth": 3}
        )
        self.report = self.out / "qzx.example.json"
        write_json_atomic(
            self.report,
            {
                "target": "qzx.example",
                "target_normalized": "qzx.example",
                "type": "domain",
                "verdict": {"label": "DA VERIFICARE", "score": 9},
            },
        )
        self.key = entity_key("domain", "qzx.example")

    def tearDown(self):
        self.tmp.cleanup()

    def _save(self, completed=None, fingerprint=None, now=NOW):
        save_pivot_checkpoint(
            self.checkpoint,
            seeds=["qzx.example"],
            fingerprint=fingerprint or self.fingerprint,
            completed=completed or {self.key: str(self.report)},
            now=now,
        )

    def _load(self, fingerprint=None, now=NOW):
        return load_pivot_checkpoint(
            self.checkpoint,
            output_dir=self.out,
            fingerprint=fingerprint or self.fingerprint,
            key_for=entity_key,
            now=now,
        )

    def test_ripresa_valida(self):
        self._save()
        reports, completed, notes = self._load()
        self.assertEqual(list(reports), [self.key])
        self.assertEqual(completed[self.key], str(self.report.resolve()))
        self.assertEqual(notes, [])

    def test_configurazione_diversa_ignorata(self):
        self._save()
        other = execution_fingerprint({"seeds": ["qzx.example"], "depth": 2})
        reports, _, notes = self._load(fingerprint=other)
        self.assertEqual(reports, {})
        self.assertIn("altra configurazione", notes[0])

    def test_checkpoint_vecchio_ignorato(self):
        self._save(now=NOW - timedelta(days=8))
        reports, _, notes = self._load()
        self.assertEqual(reports, {})
        self.assertIn("piu' vecchio", notes[0])

    def test_legacy_senza_impronta_ignorato(self):
        write_json_atomic(
            self.checkpoint,
            {"seeds": ["qzx.example"], "completed": {self.key: str(self.report)}},
        )
        reports, _, notes = self._load()
        self.assertEqual(reports, {})
        self.assertIn("formato precedente", notes[0])

    def test_report_parziale_e_incoerente_scartati(self):
        partial = self.out / "parziale.json"
        write_json_atomic(
            partial,
            {
                "target_normalized": "qzx.example",
                "type": "domain",
                "partial": True,
            },
        )
        wrong = self.out / "altro.json"
        write_json_atomic(
            wrong,
            {"target_normalized": "altro.example", "type": "domain"},
        )
        self._save(
            completed={
                self.key: str(partial),
                entity_key("domain", "altro.example"): str(self.report),
                "domain:fuori.example": str(self.out.parent / "fuori.json"),
            }
        )
        reports, completed, notes = self._load()
        self.assertEqual(reports, {})
        self.assertEqual(completed, {})
        self.assertEqual(len(notes), 3)

    def test_clear(self):
        self._save()
        clear_pivot_checkpoint(self.checkpoint)
        self.assertFalse(self.checkpoint.exists())
        clear_pivot_checkpoint(self.checkpoint)  # idempotente


if __name__ == "__main__":
    unittest.main()
