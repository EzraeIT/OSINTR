"""Librerie opzionali + IA entita'/verdetto/pivot (v0.8.0)."""

from __future__ import annotations

import unittest
from unittest import mock

from osintr.analysis.ai_insights import (
    entity_candidates,
    explain_verdict,
    parse_ai_json,
    render_ai_section,
    resolve_entities,
    suggest_pivots,
)
from osintr.analysis.correlation import find_correlations
from osintr.optional_libs import (
    domain_parts,
    extract_html_contacts,
    graph_centrality,
    library_status,
    name_similarity,
    phone_details,
    registrable_domain,
    similar_name_pairs,
)
from osintr.sources._common import error_result, ok_result, skipped_result


class FakeChain:
    def __init__(self, text=None, status="ok"):
        self.text = text
        self.status = status
        self.prompts = []

    def complete(self, prompt, source_id="ai_insight"):
        self.prompts.append((prompt, source_id))
        if self.status == "ok":
            return ok_result(
                source_id,
                {"analysis": self.text, "provider": "gemini", "model_used": "test"},
            )
        if self.status == "skipped":
            return skipped_result(source_id, "Nessuna chiave AI impostata.")
        if self.status == "timeout":
            raise TimeoutError("tempo scaduto")
        return error_result(source_id, "provider AI non raggiungibile")


class TestOptionalLibs(unittest.TestCase):
    def test_registrable_domain_compound_suffix(self):
        self.assertEqual(registrable_domain("app.esempio.com.br"), "esempio.com.br")
        self.assertEqual(registrable_domain("www.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("a.b.esempio.com"), "esempio.com")
        parts = domain_parts("app.esempio.com.br")
        self.assertEqual(parts["domain"], "esempio")
        self.assertEqual(parts["suffix"], "com.br")

    def test_name_similarity_subset_and_generic(self):
        score = name_similarity(
            "ANTONIO EXEMPLO SINTETICO", "Antonio Exemplo Sintetico Oliveira"
        )
        self.assertGreaterEqual(score, 90)
        self.assertEqual(name_similarity("Mario", "Mario Rossi"), 0.0)
        self.assertLess(name_similarity("Mario Rossi", "Luigi Verdi"), 90)
        pairs = similar_name_pairs(
            ["ANTONIO EXEMPLO SINTETICO", "ANTONIO EXEMPLO SINTETICO OLIVEIRA", "MARIO ROSSI"]
        )
        self.assertEqual(len(pairs), 1)

    def test_html_contacts_attributes(self):
        html = (
            '<a href="mailto:Contatti@Esempio.com?subject=x">scrivici</a>'
            '<a href="tel:+39 351 000 0000">chiama</a>'
            '<a href="https://instagram.com/esempio">ig</a>'
            "<script>var x='nascosta@esempio.com'</script>"
            "<p>altro@esempio.com</p>"
        )
        result = extract_html_contacts(html, "https://esempio.com/")
        self.assertIn("contatti@esempio.com", result["emails"])
        self.assertIn("altro@esempio.com", result["emails"])
        self.assertNotIn("nascosta@esempio.com", result["emails"])
        self.assertTrue(any("351" in phone for phone in result["phones"]))
        self.assertTrue(any("instagram" in link for link in result["links"]))

    def test_library_status_injected(self):
        status = library_status({"dnspython": True, "rapidfuzz": False})
        by_key = {lib["key"]: lib for lib in status}
        self.assertTrue(by_key["dnspython"]["present"])
        self.assertFalse(by_key["rapidfuzz"]["present"])
        self.assertIn("fallback", by_key["rapidfuzz"]["ish"])

    def test_phone_details_shape(self):
        result = phone_details("+393510000000")
        self.assertIn("engine", result)
        self.assertIn("possible", result)

    def test_graph_centrality_top_hub(self):
        result = graph_centrality(
            ["a", "b", "c"], [("a", "b"), ("a", "c")]
        )
        self.assertEqual(result["top"][0]["node"], "a")
        self.assertGreater(result["centrality"]["a"]["degree"], 0)

    def test_correlation_similar_names_weak(self):
        reports = {
            "societa-a": {
                "type": "cnpj",
                "company_registry": {
                    "found": True,
                    "socios": [
                        {"nome": "ANTONIO EXEMPLO SINTETICO", "qualificacao": "Administrador"}
                    ],
                },
            },
            "societa-b": {
                "type": "nif_pt",
                "company_registry": {
                    "found": True,
                    "socios": [
                        {
                            "nome": "ANTONIO EXEMPLO SINTETICO OLIVEIRA",
                            "qualificacao": "Administrador",
                        }
                    ],
                },
            },
        }
        correlations = find_correlations(reports)
        similar = [c for c in correlations if "Nome simile" in c["type"]]
        self.assertEqual(len(similar), 1)
        self.assertEqual(similar[0]["strength"], "weak")


class TestAIInsights(unittest.TestCase):
    def test_parse_ai_json_fence_and_garbage(self):
        self.assertEqual(parse_ai_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertIsNone(parse_ai_json("nessun json qui"))
        self.assertIsNone(parse_ai_json("{rotto"))

    def test_explain_verdict_ok_and_skipped(self):
        data = {
            "target": "esempio.com",
            "type": "domain",
            "verdict": {"verdict": "SOSPETTO", "score": 33, "reasons": ["noindex"]},
            "findings": [{"code": "WEB_NOINDEX", "evidence": "meta robots"}],
        }
        ok = explain_verdict(FakeChain(
            '{"affermazioni": [{"testo": "Verdetto SOSPETTO con punteggio 33.",'
            ' "citazioni": ["verdict:esempio.com"]}]}'
        ), data)
        self.assertEqual(ok["status"], "ok")
        self.assertIn("regole", ok["note"])
        skipped = explain_verdict(FakeChain(status="skipped"), data)
        self.assertEqual(skipped["status"], "skipped")
        timeout = explain_verdict(FakeChain(status="timeout"), data)
        self.assertEqual(timeout["status"], "error")
        self.assertIn("continua senza", timeout["error"])

    def test_resolve_entities_valid_schema(self):
        chain = FakeChain(
            '{"valutazioni": [{"candidato": "A ~ B", "esito": "possibile",'
            ' "confidenza": 0.6, "motivazione": "nome simile, ruolo uguale",'
            ' "evidenze_citate": ["candidate:C1"],'
            ' "cosa_manca_per_confermare": "documento o data di nascita"}]}'
        )
        result = resolve_entities(chain, [{"kind": "nome_simile", "value": "A ~ B"}])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["valutazioni"][0]["esito"], "possibile")

    def test_resolve_entities_malformed_discarded(self):
        for text in (
            "testo libero senza json",
            '{"valutazioni": [{"esito": "certo", "confidenza": 2}]}',
            '{"altro": []}',
        ):
            result = resolve_entities(
                FakeChain(text), [{"kind": "nome_simile", "value": "A ~ B"}]
            )
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["valutazioni"], [])

    def test_resolve_entities_no_candidates(self):
        result = resolve_entities(FakeChain(), [])
        self.assertEqual(result["status"], "skipped")

    def test_suggest_pivots_valid_and_malformed(self):
        chain = FakeChain(
            '{"ranking": [{"entita": "512345678", "motivo": "NIF dichiarato"}],'
            ' "falsi_positivi_probabili": [{"entita": "cdn.cloudflare.com",'
            ' "motivo": "infrastruttura condivisa"}]}'
        )
        result = suggest_pivots(chain, [{"value": "512345678", "type": "nif_pt"}])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["ranking"][0]["entita"], "512345678")
        bad = suggest_pivots(FakeChain("boh"), [{"value": "x"}])
        self.assertEqual(bad["status"], "error")
        self.assertEqual(bad["ranking"], [])

    def test_entity_candidates_same_name(self):
        reports = {
            "a.com": {"type": "domain", "whois": {"raw": "owner: Mario Rossi"}},
            "b.com": {"type": "domain", "whois": {"raw": "owner: Mario Rossi"}},
        }
        candidates = entity_candidates(reports)
        self.assertTrue(any(c["kind"] == "stesso_nome" for c in candidates))

    def test_render_ai_section(self):
        text = render_ai_section(
            {
                "provider": "gemini",
                "model_used": "test",
                "explain": {"status": "ok", "text": "Spiegazione."},
                "entities": {"status": "skipped", "error": "nessun candidato"},
                "pivot_suggestion": {
                    "status": "ok",
                    "ranking": [{"entita": "x.com", "motivo": "forte"}],
                    "falsi_positivi_probabili": [],
                },
            }
        )
        self.assertIn("SINTESI AI", text)
        self.assertIn("Spiegazione.", text)
        self.assertIn("x.com", text)


class TestDoctorLibraries(unittest.TestCase):
    def test_doctor_optional_libraries_check(self):
        from osintr.doctor import _check_optional_libraries

        check = _check_optional_libraries({"dnspython": True, "rapidfuzz": False})
        self.assertEqual(check.nome, "Librerie opzionali")
        self.assertIn("rapidfuzz", check.dettaglio)
        self.assertIn("fallback stdlib", check.dettaglio)


if __name__ == "__main__":
    unittest.main()
