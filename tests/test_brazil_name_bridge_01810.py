"""Regressione 0.18.10: ponte nome/marchio -> registro Brasile.

Schema risposta modellato sulla verifica live Casa dos Dados
(2026-12-15): POST /v5/public/cnpj/pesquisa {"nome_empresa": [...]}
-> {"total": N, "cnpjs": [{cnpj, razao_social, nome_fantasia,
situacao_cadastral: {situacao_atual}}]}. Nomi/CNPJ qui sintetici.
"""
import json
import unittest

from osintr.sources.registries import RegistrySources
from osintr.use_cases.pivot import extract_entities_detailed


class _Response:
    def __init__(self, payload, status=200):
        self.status = status
        self.text = json.dumps(payload)
        self.headers = {}

    def json(self):
        return json.loads(self.text)


class _FakeHttp:
    """Risponde in base al nome_empresa richiesto; registra le query."""

    def __init__(self, by_name):
        self.by_name = by_name
        self.queries = []

    def post(self, url, data=None, headers=None, params=None, **kw):
        body = json.loads(data.decode()) if data else (kw.get('json') or {})
        name = (body.get("nome_empresa") or [""])[0]
        self.queries.append((name, body.get("situacao_cadastral")))
        payload = self.by_name.get(name, {"total": 0, "cnpjs": []})
        if callable(payload):
            payload = payload(body)
        return _Response(payload)

    def get(self, url, headers=None, params=None):
        return _Response({}, status=404)


def _cand(cnpj, razao, fantasia=""):
    return {
        "cnpj": cnpj, "razao_social": razao, "nome_fantasia": fantasia,
        "situacao_cadastral": {"situacao_atual": "ATIVA"},
    }


class BrazilNameBridgeTests(unittest.TestCase):
    def test_strong_candidates_accepted(self):
        http = _FakeHttp({"QZX LOTTERIA": {"total": 3, "cnpjs": [
            _cand("11222333000181", "QZX LOTTERIA LTDA", "QZX LOTTERIA"),
            _cand("44555666000181", "QZX LOTTERIA SPE LTDA"),
            _cand("77888999000181", "OUTRA EMPRESA LTDA", "QZX"),
        ]}})
        result = RegistrySources(http).brazil_name_search("QZX LOTTERIA")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(
            result.data["accepted_cnpjs"],
            ["11222333000181", "44555666000181"],
        )
        weak = [c for c in result.data["candidates"] if not c["accepted"]]
        self.assertEqual(len(weak), 1)
        self.assertIn("debole", weak[0]["reason"])

    def test_not_found_is_ok_not_degraded(self):
        http = _FakeHttp({})
        result = RegistrySources(http).brazil_name_search("QZX CLUB")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data["total"], 0)
        self.assertEqual(result.data["accepted_cnpjs"], [])

    def test_ambiguous_total_degraded_no_cascade(self):
        cands = [
            _cand("11222333000181", "QZX LOTTERIA NORTE LTDA"),
            _cand("44555666000181", "QZX LOTTERIA SUL LTDA"),
        ]
        http = _FakeHttp({"QZX LOTTERIA": {"total": 57, "cnpjs": cands}})
        result = RegistrySources(http).brazil_name_search("QZX LOTTERIA")
        self.assertEqual(result.status.status, "degraded")
        self.assertEqual(result.data["accepted_cnpjs"], [])
        self.assertTrue(result.data["degraded"])

    def test_exact_match_wins_despite_ambiguity(self):
        cands = [
            _cand("11222333000181", "QZX LOTTERIA LTDA", "QZX LOTTERIA"),
            _cand("44555666000181", "QZX LOTTERIA NORTE LTDA"),
        ]
        http = _FakeHttp({"QZX LOTTERIA": {"total": 57, "cnpjs": cands}})
        result = RegistrySources(http).brazil_name_search("QZX LOTTERIA")
        self.assertEqual(result.data["accepted_cnpjs"], ["11222333000181"])

    def test_generic_name_skipped(self):
        http = _FakeHttp({})
        result = RegistrySources(http).brazil_name_search("CLUB")
        self.assertEqual(result.status.status, "skipped")
        self.assertEqual(http.queries, [])

    def test_network_failure_is_error_declared(self):
        class DeadHttp(_FakeHttp):
            def post(self, *args, **kwargs):
                return _Response({}, status=0)

        result = RegistrySources(DeadHttp({})).brazil_name_search(
            "QZX LOTTERIA")
        self.assertEqual(result.status.status, "error")
        self.assertEqual(result.data["accepted_cnpjs"], [])

    def test_pivot_extraction_accepted_only(self):
        report = {
            "target": "QZX LOTTERIA", "type": "company_name",
            "brazil_name_search": {"candidates": [
                {"cnpj": "11222333000181", "accepted": True,
                 "match": "exact", "reason": "match esatto"},
                {"cnpj": "44555666000181", "accepted": False,
                 "match": "weak", "reason": "match debole"},
            ]},
        }
        entities, discarded = extract_entities_detailed(
            report, "QZX LOTTERIA", "company_name")
        values = [(e.value, e.type, e.source) for e in entities]
        self.assertIn(
            ("11222333000181", "cnpj", "brazil_name_search"), values)
        self.assertNotIn("44555666000181", [e.value for e in entities])
        self.assertTrue(any(
            d.get("value") == "44555666000181" for d in discarded))


if __name__ == "__main__":
    unittest.main()
