"""Gara parallela provider ranking IA (0.18.40), solo sintetici."""
import json, time, unittest
from types import SimpleNamespace
from osintr.analysis.ai_cascade import build_ai_cascade_ranker

def result(text):
    return SimpleNamespace(ok=True, data={"analysis": text, "model_used": "synthetic"}, status=SimpleNamespace(status="ok", error=""))
class Slow:
    def complete(self, prompt, source_id):
        time.sleep(2); return result(json.dumps({"proposte":[{"key":"K1","pertinenza":90,"motivazione":"collegato","citazioni":["C1"]}]}))
class Fast:
    def complete(self, prompt, source_id):
        return result(json.dumps({"proposte":[{"key":"K1","pertinenza":80,"motivazione":"collegato","citazioni":["C1"]}]}))
class Chain:
    def _ordered(self): return [("gemini", Slow()), ("groq", Fast())]
class RaceTests(unittest.TestCase):
    def test_fast_provider_wins_without_waiting_slow(self):
        ranker=build_ai_cascade_ranker(Chain())
        start=time.monotonic()
        out=ranker([{"key":"domain:esempio.invalid","value":"esempio.invalid","type":"domain","depth":1,"strength":"forte","confidence":"alta","from_target":"seed.invalid","source":"synthetic","reason":"link","citation_refs":["ref-1"]}], {"seeds":["seed.invalid"],"scanned":[],"timeout_seconds":5})
        self.assertLess(time.monotonic()-start, 1.5)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["provider"], "groq")
        self.assertEqual(out["proposals"][0]["relevance"], 80)
if __name__=="__main__": unittest.main()
