"""Audit finale 0.18.14: regressioni checkpoint/IA/verdetto/EE.

Solo fixture sintetiche, nessuna rete.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from osintr.analysis.ai_cascade import build_ai_cascade_ranker
from osintr.persistence.json_store import write_json_atomic
from osintr.persistence.pivot_checkpoint import (
    execution_fingerprint,
    load_pivot_checkpoint,
    save_pivot_checkpoint,
)
from osintr.sources.country_registries import (
    CountryRegistriesConfig,
    CountryRegistriesSource,
)
from osintr.testing.fakes import FakeResponse
from osintr.use_cases.pivot import entity_key, network_verdict

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


class _FakeHttp:
    def __init__(self, payload):
        self.payload = payload

    def get(self, url, headers=None, params=None):
        return FakeResponse(
            url, 200, {}, json.dumps(self.payload).encode(), [], error=""
        )


class TestCheckpointAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.checkpoint = self.out / "pivot_checkpoint_qzx.json"
        self.report = self.out / "qzx.example.json"
        write_json_atomic(self.report, {
            "target_normalized": "qzx.example", "type": "domain",
            "verdict": {"label": "DA VERIFICARE", "score": 9},
        })
        self.key = entity_key("domain", "qzx.example")
        self.fingerprint = execution_fingerprint(
            {"seeds": ["qzx.example"], "fast": False}
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _save_load(self, fingerprint=None, saved_at=NOW):
        save_pivot_checkpoint(
            self.checkpoint, seeds=["qzx.example"],
            fingerprint=self.fingerprint,
            completed={self.key: str(self.report)}, now=saved_at,
        )
        return load_pivot_checkpoint(
            self.checkpoint, output_dir=self.out,
            fingerprint=fingerprint or self.fingerprint,
            key_for=entity_key, now=NOW,
        )

    def test_fast_non_riusabile_in_full(self):
        fast = execution_fingerprint({"seeds": ["qzx.example"], "fast": True})
        reports, _, notes = self._save_load(fingerprint=fast)
        self.assertEqual(reports, {})
        self.assertIn("altra configurazione", notes[0])

    def test_data_futura_ignorata(self):
        reports, _, notes = self._save_load(
            saved_at=NOW + timedelta(days=2)
        )
        self.assertEqual(reports, {})
        self.assertIn("futura", notes[0])

    def test_tipo_mancante_scartato(self):
        write_json_atomic(self.report, {
            "target_normalized": "qzx.example",
            "verdict": {"label": "DA VERIFICARE", "score": 9},
        })
        reports, _, notes = self._save_load()
        self.assertEqual(reports, {})
        self.assertEqual(len(notes), 1)


class TestNetworkVerdictAudit(unittest.TestCase):
    def _node(self, target, verdict="PULITO", score=0, depth=0):
        return {
            "target": target, "type": "domain", "depth": depth,
            "source": "seed" if depth == 0 else "linked_domain",
            "from_target": "" if depth == 0 else "qzx.example",
            "status": "ok",
            "verdict": {"verdict": verdict, "score": score},
        }

    def test_budget_skipped_vieta_pulito(self):
        out = network_verdict(
            [self._node("qzx.example")], [],
            skipped=[{
                "value": "altro.example",
                "skip_reason": "budget tempo esaurito (60 s)",
            }],
        )
        self.assertEqual(out["verdict"], "DA VERIFICARE")
        self.assertFalse(out["coverage"]["complete"])
        self.assertEqual(
            out["coverage"]["unscanned_targets"], ["altro.example"]
        )

    def test_oltre_profondita_non_blocca_pulito(self):
        out = network_verdict(
            [self._node("qzx.example")], [],
            skipped=[{
                "value": "altro.example",
                "skip_reason": "oltre la profondita' massima (2)",
            }],
        )
        self.assertEqual(out["verdict"], "PULITO")

    def test_pulito_con_score_alto_incoerente(self):
        out = network_verdict(
            [self._node("qzx.example", score=80)], []
        )
        self.assertNotEqual(out["verdict"], "PULITO")

    def test_depth_malformata_non_crasha(self):
        node = self._node("qzx.example")
        node["depth"] = "boh"
        out = network_verdict([node], [])
        self.assertIn(out["verdict"], {"PULITO", "DA VERIFICARE"})


class TestAiCascadeAudit(unittest.TestCase):
    def test_chiave_lunga_non_troncata(self):
        long_key = "company_name:" + "qzx " * 60

        class Status:
            status = "ok"
            error = None

        class Result:
            ok = True
            status = Status()
            metadata = {}
            data = {}

        class Chain:
            def complete_validated(self, prompt, _source, validate):
                payload = json.loads(prompt.split("DATI:\n", 1)[1])
                cand = payload["candidati"][0]
                text = json.dumps({"proposte": [{
                    "key": cand["key"], "pertinenza": 88,
                    "motivazione": "sintetica",
                    "citazioni": cand["citazioni_ammesse"][:1],
                }]})
                result = Result()
                result.data = {
                    "analysis": text, "provider": "fake",
                    "model_used": "fake-1", "validated": validate(text),
                    "provider_tentati": [],
                }
                return result

        out = build_ai_cascade_ranker(Chain())(
            [{
                "key": long_key, "value": "Qzx Sintetica",
                "type": "company_name", "depth": 1, "strength": "forte",
                "confidence": "alta", "from_target": "qzx.example",
                "source": "fixture", "reason": "sintetica",
                "citation_refs": ["riferimento sintetico"],
            }],
            {"seeds": ["qzx.example"], "scanned": []},
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["proposals"][0]["key"], long_key)
        self.assertEqual(out["proposals"][0]["relevance"], 88)


class TestEstoniaAudit(unittest.TestCase):
    def _source(self, payload):
        return CountryRegistriesSource(
            _FakeHttp(payload), CountryRegistriesConfig(now=lambda: NOW)
        )

    def test_status_non_ok_errore_non_assenza(self):
        result = self._source(
            {"status": "ERROR", "data": []}
        ).lookup("EE", "12345678")
        self.assertEqual(result.status.status, "error")

    def test_reg_code_zero_iniziale_preservato(self):
        result = self._source({
            "status": "OK",
            "data": [{
                "company_id": 1, "reg_code": 1234567,
                "name": "Qzx Alfa AS", "historical_names": [],
                "status": "R", "legal_address": "Naide tn 1",
                "zip_code": "10111", "legal_form": "1",
                "url": "https://ariregister.rik.ee/eng/company/01234567/Qzx",
            }],
        }).lookup("EE", "01234567")
        self.assertEqual(result.data["trovati"], 1)


if __name__ == "__main__":
    unittest.main()
