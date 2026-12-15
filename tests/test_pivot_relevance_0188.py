"""Relevance gating cascata 0.18.8: regressione screenshot v0.18.7.

Dal marchio generico "QZX CLUB" (sintetico, forma anonimizzata) la
cascata scansionava club omonimi a Barbados/Malta trovati da ICIJ per
il solo token CLUB. Ora: omonimie deboli scartate con motivo, societa'
con token distintivo/CNPJ e partner da registro sempre in coda.
Nessuna rete, nessun dato personale.
"""

from __future__ import annotations

import unittest

from osintr.use_cases.pivot import (
    PivotConfig,
    PivotEngine,
    extract_entities_detailed,
)

CNPJ_1 = "11222333000181"
CNPJ_2 = "99888777000100"

SCREENSHOT_HOMONYMS = [
    "CLUB MORGAN ROAD, CLUB MORGAN, CHRIST CHURCH, BARBADOS",
    "MED CLUB SWIEQI",
    "CLUB MISTRAL, BARBADOS WIND SURFING CLUB, MAXWELL, "
    "CHRIST CHURCH, BARBADOS",
    "CLUB ROCKLEY, GOLF CLUB ROAD, CHRIST CHURCH, BARBADOS",
]

BRAND_REPORT = {
    "target": "QZX CLUB",
    "type": "company_name",
    "verdict": {"verdict": "DA VERIFICARE", "score": 5, "reasons": []},
    "icij": {
        "query": "QZX CLUB",
        "matches": [
            {"name": name, "description": name, "score": 61.0,
             "match": False, "type": "Entity"}
            for name in SCREENSHOT_HOMONYMS
        ] + [
            {"name": "QZX LOTTERIA LTDA", "description": "FORTALEZA, BRASIL",
             "score": 72.0, "match": False, "type": "Entity"},
        ],
        "count": 5,
    },
    "dorking": {
        '"QZX CLUB" CNPJ': {
            "query": '"QZX CLUB" CNPJ',
            "results": [
                {"url": "https://clubmorgan.example-bb.com/",
                 "title": "CLUB MORGAN BARBADOS",
                 "snippet": "Club Morgan Road, Christ Church, Barbados"},
                {"url": "https://consulta-sintetica.com.br/",
                 "title": "QZX LOTTERIA LTDA",
                 "snippet": f"CNPJ {CNPJ_1} Fortaleza Brasil"},
            ],
            "count": 2,
        }
    },
}

SEED_REPORT = {
    "target": "qzxloteria.com.br",
    "type": "domain",
    "verdict": {"verdict": "DA VERIFICARE", "score": 5, "reasons": []},
    "telegram": {
        "direct_handle_check": {
            "checked_handle": "qzxloteria",
            "page_found": True,
            "channel_title": "QZX CLUB",
            "channel_description": "Canal oficial",
        },
        "search_results": {"results": [], "count": 0},
    },
}

CNPJ_REPORT = {
    "target": CNPJ_1,
    "type": "cnpj",
    "verdict": {"verdict": "DA VERIFICARE", "score": 5, "reasons": []},
    "company_registry": {
        "found": True,
        "cnpj": CNPJ_1,
        "razao_social": "QZX LOTTERIA LTDA",
        "nome_fantasia": "QZX CLUB",
        "uf": "CE",
        "socios": [
            {"nome": "Ana Sintetica Lima", "qualificacao": "Administrador"},
            {"nome": "HOLDING SINTETICA LTDA",
             "qualificacao": "Socio pessoa juridica", "cnpj": CNPJ_2},
        ],
    },
}

REPORTS = {
    "qzxloteria.com.br": SEED_REPORT,
    "QZX CLUB": BRAND_REPORT,
    CNPJ_1: CNPJ_REPORT,
}


class RelevanceGateTests(unittest.TestCase):
    def test_screenshot_homonyms_discarded_with_reason(self):
        entities, discarded = extract_entities_detailed(
            BRAND_REPORT, "QZX CLUB", "company_name",
            context_targets=("qzxloteria.com.br",))
        values = [e.value for e in entities]
        for name in SCREENSHOT_HOMONYMS:
            self.assertNotIn(name, values)
        self.assertNotIn("clubmorgan.example-bb.com", values)
        reasons = {d["value"]: d["discard_reason"] for d in discarded}
        for name in SCREENSHOT_HOMONYMS:
            self.assertIn(name, reasons)
            self.assertIn("omonimia debole", reasons[name])
            self.assertIn("CLUB", reasons[name])
        # Token distintivo QZX + CNPJ: societa' reale mai persa.
        self.assertIn("QZX LOTTERIA LTDA", values)
        self.assertIn(CNPJ_1, values)

    def test_generic_plus_coherent_country_passes(self):
        report = {
            "target": "QZX CLUB", "type": "company_name",
            "gleif": {"matches": [{
                "name": "CLUB LOTERIA FORTALEZA BRASIL",
                "description": "FORTALEZA, BRASIL",
                "score": 58.0, "match": False,
            }]},
        }
        entities, _ = extract_entities_detailed(
            report, "QZX CLUB", "company_name",
            context_targets=("qzxloteria.com.br",))
        self.assertIn("CLUB LOTERIA FORTALEZA BRASIL",
                      [e.value for e in entities])

    def test_registry_partners_never_gated(self):
        entities, _ = extract_entities_detailed(
            CNPJ_REPORT, CNPJ_1, "cnpj")
        values = [e.value for e in entities]
        self.assertIn(CNPJ_2, values)
        self.assertIn("HOLDING SINTETICA LTDA", values)
        self.assertIn("Ana Sintetica Lima", values)

    def test_cascade_does_not_scan_homonyms_but_scans_real_company(self):
        calls = []

        def scanner(value, entity_type):
            calls.append(value)
            return REPORTS.get(value, {
                "target": value, "type": entity_type,
                "verdict": {"verdict": "DA VERIFICARE", "score": 0,
                            "reasons": []},
            })

        engine = PivotEngine(
            scanner=scanner,
            config=PivotConfig(depth=3, max_targets=25,
                               target_timeout=0, workers=1))
        result = engine.run(["qzxloteria.com.br"])
        scanned = [node["target"] for node in result["nodes"]]
        for name in SCREENSHOT_HOMONYMS:
            self.assertNotIn(name, scanned)
        self.assertIn("QZX CLUB", scanned)
        self.assertIn(CNPJ_1, scanned)
        self.assertIn(CNPJ_2, scanned)  # partner da registro
        discarded_values = [d["value"]
                            for d in result["discarded_entities"]]
        for name in SCREENSHOT_HOMONYMS:
            self.assertIn(name, discarded_values)


if __name__ == "__main__":
    unittest.main()
