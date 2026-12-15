"""Cascata pivot vera 0.18.7: fixture sintetica, nessuna rete, nessun dato reale.

Ispirata alla forma di un dominio parcheggiato (homepage "coming soon",
canale Telegram con titolo marchio, WHOIS con organizzazione): il seed
deve generare marchio/handle/dominii, il marchio deve generare CNPJ e
dominii via dorking/registry prior, e da li' telefoni, amministratori,
email, wallet, IBAN e nuovi target devono entrare in coda entro
depth/max/budget, con saltati e scartati sempre motivati.
"""

from __future__ import annotations

import unittest

from osintr.analysis.graph_model import model_from_pivot
from osintr.domain.targets import Target, TargetType, classify_target
from osintr.scanners._common import ScannerServices
from osintr.scanners.person import CompanyNameScanner
from osintr.use_cases.pivot import (
    PivotConfig,
    PivotEngine,
    extract_entities_detailed,
    render_pivot_tree,
)
from osintr.use_cases.scan_target import ScanDispatcher

CNPJ_1 = "11222333000181"
CNPJ_2 = "99888777000100"
CNPJ_3 = "44555666000181"
IBAN = "PT88001099887766554433221"
WALLET_TRON = "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"
WALLET_TRON_2 = "TBthewbwcZKTd99XrfwoUzpTtvmkoFqt9q"
WALLET_EVM = "0x" + "1" * 40
PHONE = "+558530000001"
ADMIN = "Ana Sintetica Lima"
SOCIO = "Bruno Sintetico Reis"
GMAIL = "contato.sintetico@gmail.com"


def verdict():
    return {"verdict": "DA VERIFICARE", "score": 10, "reasons": ["fixture"]}


SEED_REPORT = {
    "target": "loteria-sintetica.com",
    "type": "domain",
    "verdict": verdict(),
    "http_fingerprint": {
        "final_url": "https://loteria-sintetica.com/",
        "emails_found": [],
        "phones_found": [],
        "company_ids_found": {},
        "crypto_addresses_found": {},
        "social_links_found": {},
        "_visible_text": "Coming Soon loteria-sintetica.com",
    },
    "additional_pages": {
        "emails_found": ["suporte@loteria-sintetica.com"],
        "phones_found": [],
        "crypto_found": {},
        "company_ids_found": {},
        "social_links_found": {"telegram": ["loteriasintetica"]},
        "external_links": ["https://parceiro-sintetico.com.br/oferta"],
    },
    "js_analysis": {
        "emails": [],
        "wallets": {},
        "handles": [],
        "external_urls": [
            "https://www.squarespace.com",
            "https://o123.ingest.sentry.io/api/1/envelope/",
            "https://example.com/pagina",
            "https://fonts.googleapis.com/css?family=Montserrat",
        ],
    },
    "hunter": {
        "domain": "loteria-sintetica.com",
        "organization": "GRUPO SINTETICO",
        "emails": [{
            "value": "ana.sintetica@loteria-sintetica.com",
            "first_name": "Ana",
            "last_name": "Sintetica Lima",
            "position": "Administradora",
        }],
        "count": 1,
    },
    "theharvester": {
        "emails": ["contato@loteria-sintetica.com"],
        "hosts": ["app.loteria-sintetica.com"],
    },
    "social_profile_pivot": {
        "handles_pivoted": ["loteriasintetica"],
        "results": {
            "loteriasintetica": {
                "found_via_platform": "telegram",
                "contact_discovery": {
                    "contacts_found": [{"email": GMAIL, "name": ADMIN}],
                },
            }
        },
    },
    "telegram": {
        "search_results": {"query": "site:t.me", "results": [], "count": 0},
        "direct_handle_check": {
            "checked_handle": "loteriasintetica",
            "url": "https://t.me/loteriasintetica",
            "page_found": True,
            "channel_title": "LOTERIA SINTETICA",
            "channel_description": "Contato @loteriasintetica",
        },
    },
    "whois": {
        "raw": "Registrant Organization: GRUPO SINTETICO\n"
               "Registrant Email: abuse@squarespace.com\n"
    },
    "subdomains": {"subdomains": ["ce.loteria-sintetica.com",
                                  "www.loteria-sintetica.com"]},
    "similar_domains": {
        "registered_found": [{"domain": "loteria-sintetica.info"}]
    },
    "domain_surface": {
        "hosts": [{
            "host": "ce.loteria-sintetica.com",
            "sources": ["crt.sh"],
            "generated": False,
            "interesting": False,
        }]
    },
    "dorking": {
        '"loteria-sintetica.com"': {
            "query": '"loteria-sintetica.com"',
            "results": [{
                "url": "https://registro-sintetico.com.br/empresa",
                "title": "LOTERIA SINTETICA LTDA",
                "snippet": f"CNPJ 11.222.333/0001-81 IBAN {IBAN} "
                           f"wallet {WALLET_TRON}",
            }],
            "count": 1,
        }
    },
    "raw_sources": {"segreto": {"email": "mai-pivotare@sintetico.com"}},
}

BRAND_REPORT = {
    "target": "LOTERIA SINTETICA",
    "type": "company_name",
    "verdict": verdict(),
    "dorking": {
        '"LOTERIA SINTETICA" CNPJ': {
            "query": '"LOTERIA SINTETICA" CNPJ',
            "results": [{
                "url": "https://consulta-sintetica.com.br/",
                "title": "LOTERIA SINTETICA LTDA",
                "snippet": f"CNPJ {CNPJ_1} telefone {PHONE}",
            }],
            "count": 1,
        }
    },
    "registry_pivot": {
        "links": [{
            "type": "Ragione sociale",
            "value": "LOTERIA SINTETICA",
            "strength": "weak",
            "linked": [{
                "linked_target": CNPJ_3,
                "linked_target_type": "cnpj",
                "company": "HOLDING SINTETICA LTDA",
            }],
            "linked_targets": [CNPJ_3],
        }],
        "domain_links": [],
    },
}

CNPJ_REPORT = {
    "target": CNPJ_1,
    "type": "cnpj",
    "verdict": verdict(),
    "company_registry": {
        "found": True,
        "cnpj": CNPJ_1,
        "razao_social": "LOTERIA SINTETICA LTDA",
        "nome_fantasia": "LOTERIA SINTETICA",
        "ddd_telefone_1": "8530000001",
        "email": GMAIL,
        "iban": IBAN,
        "socios": [
            {"nome": SOCIO, "qualificacao": "Socio"},
            {"nome": ADMIN, "qualificacao": "Administrador"},
            {"nome": "HOLDING SINTETICA LTDA",
             "qualificacao": "Socio pessoa juridica", "cnpj": CNPJ_2},
            {"nome": "Socio Mascherato", "qualificacao": "Socio",
             "cnpj_cpf_do_socio": "***123456**"},
        ],
    },
    "discovered_contacts_analysis": {
        "emails": {GMAIL: {"gravatar": {"found": False}}},
        "phones": {PHONE: {"analysis": {"valid": True}}},
    },
    "discovered_crypto_analysis": {"tron": {WALLET_TRON: []}},
}

PHONE_REPORT = {
    "target": PHONE,
    "type": "phone",
    "verdict": verdict(),
    "registry_pivot": {
        "links": [{
            "type": "Telefono", "value": PHONE.lstrip("+"),
            "strength": "strong",
            "linked": [{
                "linked_target": CNPJ_2, "linked_target_type": "cnpj",
                "company": "HOLDING SINTETICA LTDA",
            }],
            "linked_targets": [CNPJ_2],
        }],
        "domain_links": [],
    },
}

ADMIN_REPORT = {
    "target": ADMIN,
    "type": "person",
    "verdict": verdict(),
    "registry_pivot": {
        "links": [{
            "type": "Nome persona", "value": ADMIN.lower(),
            "strength": "weak",
            "linked": [{
                "linked_target": "parceiro-sintetico.com.br",
                "linked_target_type": "domain",
                "company": "PARCEIRO SINTETICO LTDA",
            }],
            "linked_targets": ["parceiro-sintetico.com.br"],
        }],
        "domain_links": [],
    },
}

GMAIL_REPORT = {
    "target": GMAIL,
    "type": "email",
    "verdict": verdict(),
    "domain_pivot": {"domain": "gmail.com", "free_provider": True,
                     "declares_company": None},
    "registry_pivot": {
        "links": [{
            "type": "Email target", "value": GMAIL, "strength": "strong",
            "linked": [{
                "linked_target": CNPJ_1, "linked_target_type": "cnpj",
                "company": "LOTERIA SINTETICA LTDA",
            }],
            "linked_targets": [CNPJ_1],
        }],
        "domain_links": [],
    },
}

WALLET_REPORT = {
    "target": WALLET_TRON,
    "type": "wallet_tron",
    "verdict": verdict(),
    "crypto_heuristic": {
        "counterparties": [
            {"address": WALLET_EVM, "tx_count": 1, "direction": "in",
             "total_in": 1.0, "total_out": 0.0, "labels": []},
            {"address": WALLET_TRON_2, "tx_count": 5, "direction": "both",
             "total_in": 10.0, "total_out": 9.0, "labels": []},
        ],
        "cluster": {"co_spend_addresses": [WALLET_TRON_2]},
        "exposure": {},
    },
}

REPORTS = {
    "loteria-sintetica.com": SEED_REPORT,
    "LOTERIA SINTETICA": BRAND_REPORT,
    "GRUPO SINTETICO": {"target": "GRUPO SINTETICO", "type": "company_name",
                        "verdict": verdict()},
    CNPJ_1: CNPJ_REPORT,
    CNPJ_2: {"target": CNPJ_2, "type": "cnpj", "verdict": verdict(),
             "company_registry": {"found": True, "cnpj": CNPJ_2,
                                  "razao_social": "HOLDING SINTETICA LTDA"}},
    CNPJ_3: {"target": CNPJ_3, "type": "cnpj", "verdict": verdict()},
    PHONE: PHONE_REPORT,
    ADMIN: ADMIN_REPORT,
    GMAIL: GMAIL_REPORT,
    WALLET_TRON: WALLET_REPORT,
}


def make_engine(**kwargs):
    calls = []

    def scanner(value, entity_type):
        calls.append((value, entity_type))
        report = REPORTS.get(value)
        if report is None:
            return {"target": value, "type": entity_type, "verdict": verdict()}
        return report

    config = PivotConfig(target_timeout=0, workers=1, **kwargs)
    return PivotEngine(scanner=scanner, config=config), calls


class ExtractionTests(unittest.TestCase):
    def test_parked_seed_generates_brand_handle_and_domains(self):
        entities, discarded = extract_entities_detailed(
            SEED_REPORT, "loteria-sintetica.com", "domain")
        by_value = {(e.type, e.value) for e in entities}
        self.assertIn(("company_name", "LOTERIA SINTETICA"), by_value)
        self.assertIn(("company_name", "GRUPO SINTETICO"), by_value)
        self.assertIn(("username", "loteriasintetica"), by_value)
        self.assertIn(("domain", "ce.loteria-sintetica.com"), by_value)
        self.assertIn(("domain", "loteria-sintetica.info"), by_value)
        self.assertIn(("domain", "parceiro-sintetico.com.br"), by_value)
        self.assertIn(("cnpj", CNPJ_1), by_value)       # dorking snippet
        self.assertIn(("iban", IBAN), by_value)          # IBAN validato
        self.assertIn(("wallet_tron", WALLET_TRON), by_value)
        self.assertIn(("email", GMAIL), by_value)        # social pivot annidato
        self.assertIn(("person", ADMIN), by_value)       # hunter/contact
        # raw_sources mai letto
        self.assertNotIn("mai-pivotare@sintetico.com",
                         [e.value for e in entities])
        reasons = " ".join(d["discard_reason"] for d in discarded)
        self.assertIn("infrastruttura", reasons)
        discarded_values = [d["value"] for d in discarded]
        self.assertTrue(any("sentry" in v for v in discarded_values))
        self.assertTrue(any("example" in v for v in discarded_values))
        self.assertTrue(any("squarespace" in v for v in discarded_values))

    def test_registry_admin_before_generic_socio_and_legal_entity(self):
        entities, discarded = extract_entities_detailed(
            CNPJ_REPORT, CNPJ_1, "cnpj")
        people = [e.value for e in entities if e.type == "person"]
        self.assertLess(people.index(ADMIN), people.index(SOCIO))
        self.assertIn(CNPJ_2, [e.value for e in entities if e.type == "cnpj"])
        self.assertIn("HOLDING SINTETICA LTDA",
                      [e.value for e in entities if e.type == "company_name"])
        self.assertTrue(any("mascherato" in d["discard_reason"]
                            for d in discarded))

    def test_wallet_counterparties_all_queued_not_top5(self):
        entities, _ = extract_entities_detailed(
            WALLET_REPORT, WALLET_TRON, "wallet_tron")
        wallets = [e.value for e in entities
                   if e.type.startswith("wallet")]
        self.assertIn(WALLET_EVM, wallets)      # controparte debole inclusa
        self.assertIn(WALLET_TRON_2, wallets)   # cluster + controparte


class CascadeTests(unittest.TestCase):
    def test_full_cascade_seed_brand_cnpj_people_wallet_iban(self):
        engine, calls = make_engine(depth=3, max_targets=40)
        result = engine.run(["loteria-sintetica.com"])
        scanned = [node["target"] for node in result["nodes"]]
        types = {node["target"]: node["type"] for node in result["nodes"]}
        self.assertEqual(types["LOTERIA SINTETICA"], "company_name")
        for expected in (CNPJ_1, CNPJ_2, CNPJ_3, PHONE, ADMIN, GMAIL,
                         WALLET_TRON, IBAN, "loteriasintetica",
                         "ce.loteria-sintetica.com",
                         "parceiro-sintetico.com.br"):
            self.assertIn(expected, scanned)
        # Identificatori forti/societa' prima delle persone generiche.
        self.assertLess(scanned.index(CNPJ_1), scanned.index(SOCIO)
                        if SOCIO in scanned else len(scanned))
        self.assertIn("discarded_entities", result)
        self.assertIn("queue_stats", result)
        self.assertGreater(result["stats"]["discarded"], 0)
        tree = render_pivot_tree(result)
        self.assertIn("SCARTATI IN ESTRAZIONE", tree)
        model = model_from_pivot(result, {})
        self.assertIn("pivot_queue", model)
        self.assertEqual(
            len(model["pivot_queue"]["discarded_entities"]),
            len(result["discarded_entities"]),
        )

    def test_depth_max_and_cap_skips_are_listed_with_reasons(self):
        engine, _ = make_engine(depth=0, max_targets=40)
        result = engine.run(["loteria-sintetica.com"])
        self.assertEqual(len(result["nodes"]), 1)
        self.assertTrue(any("profondita" in s["skip_reason"]
                            for s in result["skipped"]))
        self.assertIn("SALTATI IN CODA", render_pivot_tree(result))

        engine, _ = make_engine(depth=3, max_targets=3)
        result = engine.run(["loteria-sintetica.com"])
        self.assertEqual(len(result["nodes"]), 3)
        self.assertTrue(any("budget target" in s["skip_reason"]
                            for s in result["skipped"]))

        engine, _ = make_engine(depth=2, max_targets=40,
                                type_caps={"person": 1})
        result = engine.run([CNPJ_1])
        people = [n["target"] for n in result["nodes"]
                  if n["type"] == "person"]
        self.assertEqual(people, [ADMIN])  # amministratore prima del socio
        self.assertTrue(any("tetto per tipo person" in s["skip_reason"]
                            for s in result["skipped"]))

    def test_time_budget_skip_reason(self):
        ticks = iter([0.0, 0.0, 1000.0, 1000.0, 1000.0])
        engine, _ = make_engine(depth=3, max_targets=40, budget_seconds=10)
        engine.clock = lambda: next(ticks, 1000.0)
        result = engine.run(["loteria-sintetica.com"])
        self.assertTrue(any("budget tempo" in s["skip_reason"]
                            for s in result["skipped"]))


class CompanyNameWiringTests(unittest.TestCase):
    def test_legal_form_classifies_company_name(self):
        self.assertEqual(classify_target("LOTERIA SINTETICA LTDA"),
                         "company_name")
        self.assertEqual(classify_target("Ana Sintetica Lima"), "person")

    def test_dispatcher_routes_company_name_scanner(self):
        dispatcher = ScanDispatcher.from_services(ScannerServices())
        target = Target("LOTERIA SINTETICA", "LOTERIA SINTETICA",
                        TargetType.COMPANY_NAME)
        result = dispatcher.scan(target)
        self.assertEqual(result["type"], "company_name")
        self.assertEqual(result["company_name"], "LOTERIA SINTETICA")
        self.assertIsInstance(
            dispatcher.scanners["company_name"], CompanyNameScanner)


if __name__ == "__main__":
    unittest.main()
