"""Audit cascata IA/giudizio rete 0.18.13: solo fixture sintetiche."""

from __future__ import annotations

import json
import math
import time
import unittest

from osintr.analysis.ai_cascade import (
    build_ai_cascade_ranker,
    validate_cascade_proposals,
)
from osintr.use_cases.pivot import (
    PivotConfig,
    PivotEngine,
    network_verdict,
    render_pivot_tree,
)
from tests.test_ai_cascade_01812 import EMAIL_B, _ranker, _run


class AiCascadeAuditTests(unittest.TestCase):
    def test_non_finite_relevance_rejected_not_crash(self):
        for value in (math.nan, math.inf, -math.inf, 100.6, -1):
            out = validate_cascade_proposals(
                {"proposte": [{
                    "key": "a", "pertinenza": value,
                    "motivazione": "sintetica", "citazioni": ["r", "r"],
                }]},
                {"a": ["r"]},
            )
            self.assertEqual(out, [])

    def test_prompt_never_truncated_and_omitted_declared(self):
        seen = {}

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
                seen["prompt"] = prompt
                payload = json.loads(prompt.split("DATI:\n", 1)[1])
                seen["candidates"] = payload["candidati"]
                result = Result()
                result.data = {
                    "analysis": '{"proposte": []}', "provider": "fake",
                    "model_used": "fake-1", "validated": validate(
                        '{"proposte": []}'
                    ),
                    "provider_tentati": [],
                }
                return result

        candidates = [{
            "key": f"email:utente{i}@sintetico.example",
            "value": f"utente{i}@sintetico.example",
            "type": "email", "depth": 1, "strength": "forte",
            "confidence": "alta", "from_target": "sintetico.example",
            "source": "fixture", "reason": "x" * 500,
            "citation_refs": ["riferimento " + "y" * 500],
        } for i in range(60)]
        out = build_ai_cascade_ranker(Chain())(
            candidates, {"seeds": ["sintetico.example"], "scanned": []}
        )
        self.assertLessEqual(len(seen["prompt"]), 14000)
        self.assertEqual(
            len(seen["candidates"]) + len(out["omitted_keys"]), 60
        )
        self.assertTrue(out["omitted_keys"])

    def test_timeout_circuit_breaker_no_repeated_calls(self):
        calls = []

        def slow(_candidates, _context):
            calls.append(1)
            time.sleep(0.2)
            return {"status": "ok", "proposals": []}

        result = _run(slow, ai_priority_timeout=0.02)
        self.assertEqual(len(calls), 1)
        self.assertTrue(result["ai_priority"]["disabled_reason"])

    def test_discovered_entities_get_final_ai_fields(self):
        result = _run(_ranker({EMAIL_B: 90}))
        item = next(
            x for x in result["entities_discovered"]
            if x["value"] == EMAIL_B
        )
        self.assertEqual(item["ai_relevance"], 90)
        self.assertIn("priorita' IA 90/100", render_pivot_tree(result))
        self.assertIn("Cascata IA:", render_pivot_tree(result))

    def test_network_clean_requires_complete_coverage(self):
        nodes = [
            {"target": "sintetico.example", "type": "domain", "depth": 0,
             "source": "seed", "status": "ok",
             "verdict": {"verdict": "PULITO", "score": 0}},
            {"target": "alfa@sintetico.example", "type": "email",
             "depth": 1, "from_target": "sintetico.example",
             "source": "http_fingerprint", "status": "error",
             "verdict": None},
        ]
        out = network_verdict(nodes, [])
        self.assertEqual(out["verdict"], "DA VERIFICARE")
        self.assertFalse(out["coverage"]["complete"])
        self.assertTrue(out["next_checks"])

    def test_network_score_and_duplicate_correlations_robust(self):
        nodes = [
            {"target": "sintetico.example", "type": "domain", "depth": 0,
             "source": "seed", "status": "ok",
             "verdict": {"verdict": "DA VERIFICARE", "score": "bad"}},
            {"target": "altro-sintetico.example", "type": "domain",
             "depth": 1, "from_target": "sintetico.example",
             "source": "linked_domain", "status": "ok",
             "verdict": {"verdict": "DA VERIFICARE", "score": math.inf}},
        ]
        corr = {
            "type": "email", "value": "alfa@sintetico.example",
            "strength": "strong",
            "targets": ["sintetico.example", "altro-sintetico.example"],
        }
        out = network_verdict(nodes, [corr, dict(corr)])
        self.assertEqual(out["strong_shared"], 1)
        self.assertEqual(out["worst_target_score"], 0)
        self.assertEqual(out["score"], 5)


if __name__ == "__main__":
    unittest.main()
