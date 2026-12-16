"""Cascata assistita IA 0.18.12: solo fixture sintetiche, nessuna rete.

L'IA propone pertinenza citata; le regole decidono inclusione, fasce,
tetti e verdetto. Fallback senza IA / in errore / timeout: ordine a
regole identico.
"""

from __future__ import annotations

import json
import time
import unittest

from osintr.analysis.ai_cascade import (
    build_ai_cascade_ranker,
    validate_cascade_proposals,
)
from osintr.use_cases.pivot import PivotConfig, PivotEngine

SEED = "sintetico-cripto.com"
EMAIL_A = "alfa@sintetico-cripto.com"
EMAIL_B = "beta@sintetico-cripto.com"


def _verdict():
    return {"verdict": "DA VERIFICARE", "score": 10, "reasons": ["fixture"]}


def _scanner(value, _type):
    if value == SEED:
        return {
            "target": SEED,
            "type": "domain",
            "verdict": _verdict(),
            "http_fingerprint": {
                "emails_found": [EMAIL_A, EMAIL_B],
                "phones_found": [],
                "company_ids_found": {},
                "crypto_addresses_found": {},
            },
            "linked_people": [{"name": "Persona Sintetica"}],
        }
    return {"target": value, "type": _type, "verdict": _verdict()}


def _run(ranker=None, **config_kwargs):
    config = PivotConfig(
        depth=1, max_targets=10, workers=1,
        ai_priority=ranker is not None, **config_kwargs,
    )
    engine = PivotEngine(scanner=_scanner, config=config, ai_ranker=ranker)
    return engine.run([SEED])


def _order(result):
    return [node["target"] for node in result["nodes"]]


def _ranker(scores, citation_mode="valid"):
    def rank(candidates, _context):
        proposals = []
        for cand in candidates:
            if cand["value"] in scores:
                refs = cand["citation_refs"]
                proposals.append({
                    "key": cand["key"],
                    "relevance": scores[cand["value"]],
                    "rationale": "motivazione sintetica citata",
                    "citations": refs[:1] if citation_mode == "valid"
                    else ["citazione inventata non ammessa"],
                })
        return {"status": "ok", "provider": "fake",
                "model_used": "fake-1", "proposals": proposals}
    return rank


class AiCascadeTests(unittest.TestCase):
    def test_ai_reorders_within_tier_with_citations(self):
        result = _run(_ranker({EMAIL_A: 10, EMAIL_B: 95}))
        order = _order(result)
        self.assertLess(order.index(EMAIL_B), order.index(EMAIL_A))
        node = next(n for n in result["nodes"] if n["target"] == EMAIL_B)
        self.assertEqual(node["ai_relevance"], 95)
        self.assertTrue(node["ai_citations"])
        self.assertTrue(result["ai_priority"]["enabled"])
        self.assertEqual(result["ai_priority"]["applied_total"], 2)

    def test_ai_cannot_cross_deterministic_tiers(self):
        # Persona (fascia bassa, debole) a 100 non scavalca le email forti.
        result = _run(_ranker({"Persona Sintetica": 100, EMAIL_A: 0, EMAIL_B: 0}))
        order = _order(result)
        if "Persona Sintetica" in order:
            self.assertGreater(
                order.index("Persona Sintetica"), order.index(EMAIL_A))

    def test_invented_citations_rejected_order_unchanged(self):
        baseline = _order(_run())
        result = _run(_ranker({EMAIL_A: 0, EMAIL_B: 100},
                               citation_mode="invented"))
        self.assertEqual(_order(result), baseline)
        self.assertEqual(result["ai_priority"]["applied_total"], 0)
        self.assertTrue(result["ai_priority"]["waves"][0]["rejected"])

    def test_fallback_on_error_and_timeout_identical(self):
        baseline = _order(_run())

        def boom(_c, _ctx):
            raise RuntimeError("provider giu'")

        self.assertEqual(_order(_run(boom)), baseline)

        def slow(_c, _ctx):
            time.sleep(0.4)
            return {"status": "ok", "proposals": []}

        result = _run(slow, ai_priority_timeout=0.05)
        self.assertEqual(_order(result), baseline)
        self.assertEqual(
            result["ai_priority"]["waves"][0]["status"], "fallback")

    def test_no_ai_same_inclusion_and_verdict(self):
        plain = _run()
        assisted = _run(_ranker({EMAIL_A: 5, EMAIL_B: 90}))
        self.assertEqual(
            sorted(_order(plain)), sorted(_order(assisted)))
        self.assertEqual(
            plain["network_verdict"]["verdict"],
            assisted["network_verdict"]["verdict"])
        self.assertFalse(plain["ai_priority"]["enabled"])

    def test_validate_proposals_schema(self):
        allowed = {"email:a": ["ref-a"], "email:b": ["ref-b"]}
        parsed = {"proposte": [
            {"key": "email:a", "pertinenza": 80, "motivazione": "ok",
             "citazioni": ["ref-a", "inventata"]},
            {"key": "email:ignota", "pertinenza": 90, "motivazione": "x",
             "citazioni": ["ref-a"]},
            {"key": "email:b", "pertinenza": 150, "motivazione": "x",
             "citazioni": ["ref-b"]},
        ]}
        out = validate_cascade_proposals(parsed, allowed)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["citations"], ["ref-a"])
        self.assertIsNone(validate_cascade_proposals({}, allowed))

    def test_ranker_builder_with_fake_chain(self):
        class Status:
            status = "ok"
            error = None

        class Result:
            ok = True
            status = Status()
            metadata = {}
            data = {}

        class FakeChain:
            def complete_validated(self, prompt, source_id, validate):
                payload = json.loads(prompt.split("DATI:\n", 1)[1])
                cand = payload["candidati"][0]
                text = json.dumps({"proposte": [{
                    "key": cand["key"], "pertinenza": 77,
                    "motivazione": "collegamento diretto citato",
                    "citazioni": cand["citazioni_ammesse"][:1],
                }]})
                result = Result()
                result.data = {
                    "analysis": text, "provider": "fake",
                    "model_used": "fake-1", "validated": validate(text),
                    "provider_tentati": [],
                }
                return result

        ranker = build_ai_cascade_ranker(FakeChain())
        out = ranker(
            [{"key": "email:a", "value": EMAIL_A, "type": "email",
              "depth": 1, "strength": "forte", "confidence": "alta",
              "from_target": SEED, "source": "http_fingerprint",
              "reason": "email sul sito", "citation_refs": ["ref-a"]}],
            {"seeds": [SEED], "scanned": []},
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["proposals"][0]["relevance"], 77)


if __name__ == "__main__":
    unittest.main()
