"""Test del pivot automatico: estrazione, cascata, budget, verdetto rete.

Nessuna rete: gli scanner sono finti e i dati sono fixture strutturate
come i report reali (caso sintetico tipo alfacripto: dominio -> NIF PT -> societa';
societa' BR -> soci/telefono -> altra societa' con stesso telefono).
"""

from __future__ import annotations

import unittest

from osintr.use_cases.pivot import (
    PivotConfig,
    PivotEngine,
    entity_key,
    extract_entities,
    is_infra_domain,
    network_verdict,
    render_pivot_tree,
)


def verdict(level="DA VERIFICARE", score=10):
    return {"verdict": level, "score": score, "reasons": ["fixture"]}


DOMAIN_REPORT = {
    "target": "esempio-cripto.com",
    "type": "domain",
    "verdict": verdict("SOSPETTO", 33),
    "http_fingerprint": {
        "emails_found": ["contatti@esempio-cripto.com", "abuse@namecheap.com"],
        "phones_found": ["+39 351 000 0000"],
        "company_ids_found": {"piva": ["PT512345678"]},
        "crypto_addresses_found": {
            "tron": ["TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"]
        },
    },
    "social_profiles_found": {"telegram": ["EsempioCripto"]},
    "subdomains": {"subdomains": ["app.esempio-cripto.com", "www.esempio-cripto.com"]},
    "similar_domains": {
        "registered_found": [{"domain": "esempio-cripto.net", "resolved_ip": "1.2.3.4"}]
    },
    "reverse_ip": {"co_hosted_domains": ["altro-sito.com"]},
    "ip_info": {"isp": "Cloudflare, Inc."},
    "whois": {"raw": "Registrant Email: abuse@cloudflare.com\n"},
}

NIF_REPORT = {
    "target": "512345678",
    "type": "nif_pt",
    "verdict": verdict("DA VERIFICARE", 5),
    "company_registry": {
        "name": "ESEMPIO CRIPTO, UNIPESSOAL, LDA",
        "nif": "512345678",
    },
    "linked_people": [],
}

CNPJ_A = {
    "target": "44.555.666/0001-81",
    "type": "cnpj",
    "verdict": verdict("DA VERIFICARE", 0),
    "company_registry": {
        "razao_social": "ESEMPIO PARTICIPACOES LTDA",
        "cnpj": "44.555.666/0001-81",
        "ddd_telefone_1": "8540000001",
        "email": "contato@exemplo.com.br",
        "qsa": [
            {"nome": "Ana Exemplo Lima", "qualificacao": "Administrador"},
            {"nome": "Mario Esempio", "qualificacao": "Socio"},
        ],
    },
}

CNPJ_B = {
    "target": "55.666.777/0001-81",
    "type": "cnpj",
    "verdict": verdict("SOSPETTO", 35),
    "company_registry": {
        "razao_social": "ESEMPIO FINANCEIRA LTDA",
        "cnpj": "55.666.777/0001-81",
        "ddd_telefone_1": "8540000001",
        "qsa": [{"nome": "Ana Exemplo Lima", "qualificacao": "Administrador"}],
    },
}

PHONE_REPORT = {
    "target": "+558540000001",
    "type": "phone",
    "verdict": verdict("DA VERIFICARE", 0),
    "registry_pivot": {
        "links": [
            {"target": "55.666.777/0001-81", "strength": "strong"},
        ]
    },
}


class ExtractEntitiesTests(unittest.TestCase):
    def test_domain_extracts_strong_ids_with_provenance(self):
        entities = extract_entities(DOMAIN_REPORT, "esempio-cripto.com", "domain")
        by_type = {}
        for entity in entities:
            by_type.setdefault(entity.type, []).append(entity)
        self.assertEqual(by_type["nif_pt"][0].value, "512345678")
        self.assertEqual(by_type["nif_pt"][0].confidence, "alta")
        self.assertTrue(by_type["nif_pt"][0].reason)
        self.assertEqual(by_type["nif_pt"][0].from_target, "esempio-cripto.com")
        self.assertIn("wallet_tron", by_type)
        self.assertIn("phone", by_type)
        self.assertIn("username", by_type)
        emails = [e.value for e in by_type["email"]]
        self.assertIn("contatti@esempio-cripto.com", emails)
        # Email generiche registrar/WHOIS mai pivotate.
        self.assertNotIn("abuse@namecheap.com", emails)
        self.assertNotIn("abuse@cloudflare.com", emails)

    def test_infra_and_shared_hosting_not_pivoted(self):
        self.assertTrue(is_infra_domain("cloudflare.com"))
        self.assertTrue(is_infra_domain("fonts.googleapis.com"))
        self.assertFalse(is_infra_domain("esempio-cripto.com"))
        entities = extract_entities(DOMAIN_REPORT, "esempio-cripto.com", "domain")
        domains = [e.value for e in entities if e.type == "domain"]
        # Co-hosting su Cloudflare: nessun pivot reverse-IP.
        self.assertNotIn("altro-sito.com", domains)
        self.assertIn("app.esempio-cripto.com", domains)
        typosquat = [e for e in entities if e.value == "esempio-cripto.net"][0]
        self.assertEqual(typosquat.confidence, "bassa")
        self.assertEqual(typosquat.strength, "debole")

    def test_company_extracts_socios_and_registered_phone(self):
        entities = extract_entities(CNPJ_A, "44.555.666/0001-81", "cnpj")
        people = [e.value for e in entities if e.type == "person"]
        self.assertIn("Ana Exemplo Lima", people)
        self.assertIn("Mario Esempio", people)
        for entity in entities:
            if entity.type == "person":
                self.assertEqual(entity.strength, "debole")
                self.assertIn("omonimia", entity.reason)
        phones = [e.value for e in entities if e.type == "phone"]
        self.assertIn("+558540000001", phones)
        # La societa' stessa non si auto-pivota.
        self.assertNotIn(
            entity_key("cnpj", "44555666000181"),
            [e.key for e in entities],
        )

    def test_priority_strong_ids_before_people(self):
        entities = extract_entities(CNPJ_A, "44.555.666/0001-81", "cnpj")
        types = [e.type for e in entities]
        self.assertLess(types.index("phone"), types.index("person"))


class PivotEngineTests(unittest.TestCase):
    def make_engine(self, reports, **config_kwargs):
        calls = []

        def scanner(value, entity_type):
            calls.append((value, entity_type))
            report = reports.get(value)
            if report is None:
                return {"target": value, "type": entity_type, "verdict": verdict()}
            if isinstance(report, Exception):
                raise report
            return report

        config = PivotConfig(target_timeout=0, **config_kwargs)
        return PivotEngine(scanner=scanner, config=config), calls

    def test_alfacripto_like_cascade_domain_to_nif(self):
        reports = {
            "esempio-cripto.com": DOMAIN_REPORT,
            "512345678": NIF_REPORT,
        }
        engine, calls = self.make_engine(reports, depth=1, max_targets=10)
        result = engine.run(["esempio-cripto.com"])
        scanned = [node["target"] for node in result["nodes"]]
        self.assertIn("512345678", scanned)
        # Identificatori forti prima delle persone/username.
        self.assertLess(scanned.index("512345678"), scanned.index("EsempioCripto"))
        edges = {(e["from"], e["to"]) for e in result["edges"]}
        self.assertIn(("esempio-cripto.com", "512345678"), edges)
        self.assertEqual(result["network_verdict"]["verdict"], "SOSPETTO")
        tree = render_pivot_tree(result)
        self.assertIn("VERDETTO DI RETE: SOSPETTO", tree)
        self.assertIn("512345678", tree)

    def test_company_phone_links_second_company_via_correlation(self):
        reports = {
            "44.555.666/0001-81": CNPJ_A,
            "+558540000001": PHONE_REPORT,
            "55.666.777/0001-81": CNPJ_B,
        }
        engine, _ = self.make_engine(reports, depth=2, max_targets=10)
        result = engine.run(["44.555.666/0001-81", "55.666.777/0001-81"])
        strong = [c for c in result["correlations"] if c["strength"] == "strong"]
        self.assertTrue(any(c["type"] == "Telefono" for c in strong))
        self.assertEqual(result["network_verdict"]["verdict"], "SOSPETTO")
        self.assertGreaterEqual(result["network_verdict"]["strong_shared"], 1)

    def test_anti_cycle_and_dedup(self):
        loop = {
            "target": "a-esempio.com",
            "type": "domain",
            "verdict": verdict(),
            "http_fingerprint": {"emails_found": ["x@b-esempio.com"]},
        }
        loop_b = {
            "target": "b-esempio.com",
            "type": "domain",
            "verdict": verdict(),
            "http_fingerprint": {"emails_found": ["x@a-esempio.com"]},
        }
        engine, calls = self.make_engine(
            {"a-esempio.com": loop, "b-esempio.com": loop_b},
            depth=5,
            max_targets=20,
        )
        result = engine.run(["a-esempio.com"])
        scanned = [value for value, _ in calls]
        self.assertEqual(scanned.count("a-esempio.com"), 1)
        self.assertEqual(scanned.count("b-esempio.com"), 1)
        self.assertTrue(
            any("anti-ciclo" in s["skip_reason"] for s in result["skipped"])
        )

    def test_budget_max_targets_and_depth(self):
        engine, _ = self.make_engine(
            {"esempio-cripto.com": DOMAIN_REPORT, "512345678": NIF_REPORT},
            depth=2,
            max_targets=2,
        )
        result = engine.run(["esempio-cripto.com"])
        self.assertEqual(len(result["nodes"]), 2)
        self.assertTrue(
            any("budget target" in s["skip_reason"] for s in result["skipped"])
        )

        engine, calls = self.make_engine(
            {"esempio-cripto.com": DOMAIN_REPORT}, depth=0, max_targets=10
        )
        result = engine.run(["esempio-cripto.com"])
        self.assertEqual(len(result["nodes"]), 1)
        self.assertTrue(
            any("profondita" in s["skip_reason"] for s in result["skipped"])
        )

    def test_time_budget_stops_cascade(self):
        ticks = iter([0.0, 0.0, 1000.0, 1000.0, 1000.0])
        engine, _ = self.make_engine(
            {"esempio-cripto.com": DOMAIN_REPORT}, depth=2, max_targets=10,
            budget_seconds=10,
        )
        engine.clock = lambda: next(ticks, 1000.0)
        result = engine.run(["esempio-cripto.com"])
        self.assertTrue(
            any("budget tempo" in s["skip_reason"] for s in result["skipped"])
        )

    def test_failure_does_not_block_cascade(self):
        reports = {
            "esempio-cripto.com": DOMAIN_REPORT,
            "512345678": RuntimeError("registro non raggiungibile"),
        }
        engine, _ = self.make_engine(reports, depth=1, max_targets=10)
        result = engine.run(["esempio-cripto.com"])
        statuses = {node["target"]: node["status"] for node in result["nodes"]}
        self.assertEqual(statuses["512345678"], "error")
        self.assertGreater(result["stats"]["scanned_ok"], 1)

    def test_type_caps(self):
        many = {
            "target": "esempio.com",
            "type": "domain",
            "verdict": verdict(),
            "subdomains": {
                "subdomains": [f"s{i}.esempio.com" for i in range(20)]
            },
        }
        engine, _ = self.make_engine(
            {"esempio.com": many}, depth=1, max_targets=50,
            type_caps={"domain": 3},
        )
        result = engine.run(["esempio.com"])
        domains = [n for n in result["nodes"] if n["type"] == "domain"]
        self.assertLessEqual(len(domains), 4)  # seed + tetto 3
        self.assertTrue(any("tetto per tipo" in s["skip_reason"] for s in result["skipped"]))


class NetworkVerdictTests(unittest.TestCase):
    def node(self, target, level, score):
        return {"target": target, "status": "ok", "verdict": verdict(level, score)}

    def test_shared_bonus_alone_never_suspect(self):
        nodes = [self.node("a.com", "DA VERIFICARE", 20), self.node("b.com", "DA VERIFICARE", 20)]
        correlations = [
            {"type": "Telefono", "value": "123", "strength": "strong", "targets": ["a.com", "b.com"]},
            {"type": "CNPJ", "value": "456", "strength": "strong", "targets": ["a.com", "b.com"]},
            {"type": "Email", "value": "x@y.com", "strength": "strong", "targets": ["a.com", "b.com"]},
        ]
        result = network_verdict(nodes, correlations)
        self.assertEqual(result["verdict"], "DA VERIFICARE")
        self.assertLess(result["score"], 30)

    def test_clean_network(self):
        nodes = [self.node("a.com", "PULITO", 0), self.node("b.com", "PULITO", 0)]
        self.assertEqual(network_verdict(nodes, [])["verdict"], "PULITO")

    def test_high_risk_dominates(self):
        nodes = [self.node("a.com", "ALTO RISCHIO", 80), self.node("b.com", "PULITO", 0)]
        self.assertEqual(network_verdict(nodes, [])["verdict"], "ALTO RISCHIO")


if __name__ == "__main__":
    unittest.main()
