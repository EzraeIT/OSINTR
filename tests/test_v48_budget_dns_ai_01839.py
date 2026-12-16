"""Regressioni test v48 (0.18.39), solo fixture sintetiche.

Bug corretti: budget totale incluso seed+sintesi IA, riserva tempo
per i target scoperti, chiusura rapida DNS non risolve, report
parziale username in timeout, fallback schema ai-advanced,
case_ref/prove chiave executive.
"""

from __future__ import annotations

import json
import time
import unittest

from osintr.analysis.ai_insights import advanced_analysis
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources._common import error_result, ok_result
from osintr.use_cases.pivot import PivotConfig, PivotEngine, PivotEntity


def _verdict(score=10):
    return {"verdict": "DA VERIFICARE", "score": score, "reasons": ["fixture"]}


SEED_REPORT = {
    "target": "alfa-sintetico.example",
    "type": "domain",
    "verdict": {
        "verdict": "DA VERIFICARE",
        "score": 14,
        "reasons": [
            "WEB_NOINDEX presente; darkweb segnala riscontri sintetici"
        ],
        "score_breakdown": {
            "finding_contributions": [
                {"code": "WEB_NOINDEX", "counted_points": 8, "group": "finding"},
                {"code": "darkweb", "counted_points": 6, "group": "intelligencex"},
                {"code": "WEB_ADMIN_PANEL", "counted_points": 3, "group": "finding"},
            ]
        },
    },
    "findings": [
        {
            "code": "SRC_FAVICON_EVIDENCE", "severity": "info",
            "confidence": "medium", "basis": "favicon",
            "detail": "evidenza generica sintetica",
        },
        {
            "code": "WEB_ADMIN_PANEL", "severity": "low",
            "confidence": "high", "basis": "exposures",
            "detail": "pannello sintetico raggiungibile",
        },
    ],
    "social_profiles_found": {"telegram": ["alfa_sintetico"]},
    "source_status": {"dns": {"status": "ok"}},
}


class BudgetTests(unittest.TestCase):
    def test_seed_capped_and_reserve_for_targets_and_ai(self):
        config = PivotConfig(
            depth=1, max_targets=5, budget_seconds=300,
            seed_timeout=600, subdomain_timeout=600, target_timeout=240,
            finalization_reserve_seconds=45, case_ref="TEST-SINTETICO",
        )
        engine = PivotEngine(scanner=lambda v, t: {}, config=config)
        started = 1000.0
        deadline = engine._scan_deadline(started)
        # Scansioni fermate 45s prima della fine: sintesi IA inclusa.
        self.assertEqual(deadline, started + 255)
        seed = PivotEntity(
            value="alfa-sintetico.example", type="domain",
            confidence="alta", strength="forte", from_target="",
            source="seed", reason="fixture", depth=0,
        )
        # Seed al massimo 40% del budget: resta tempo ai target.
        self.assertEqual(
            engine._entity_timeout(seed, started, deadline, now=started),
            120.0,
        )
        child = PivotEntity(
            value="alfa_sintetico", type="username",
            confidence="alta", strength="forte",
            from_target="alfa-sintetico.example", source="telegram",
            reason="fixture", depth=1,
        )
        self.assertLessEqual(
            engine._entity_timeout(child, started, deadline, now=started + 200),
            55.0,
        )

    def test_username_timeout_partial_report_persisted(self):
        persisted = {}

        def scanner(value, entity_type, partial=None, entity=None):
            if entity_type == "domain":
                return dict(SEED_REPORT)
            # Username lento senza snapshot: prima nodo error senza
            # report, ora parziale minimo persistito.
            time.sleep(3)
            return {"target": value, "type": entity_type, "verdict": _verdict()}

        def persist(value, data):
            persisted[value] = dict(data)
            return {"report_json": f"{value}.json", "report_txt": f"{value}.txt"}

        engine = PivotEngine(
            scanner=scanner,
            config=PivotConfig(
                depth=1, max_targets=5, budget_seconds=1.6,
                finalization_reserve_seconds=0.4, workers=4,
                case_ref="TEST-SINTETICO",
            ),
            persist_scan=persist,
        )
        started = time.monotonic()
        result = engine.run(["alfa-sintetico.example"])
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.2)
        nodes = {n["target"]: n for n in result["nodes"]}
        self.assertEqual(nodes["alfa_sintetico"]["status"], "partial")
        self.assertIn("alfa_sintetico", persisted)
        self.assertTrue(persisted["alfa_sintetico"]["partial"])
        self.assertTrue(
            persisted["alfa_sintetico"]["verdict"]["provisional"]
        )
        # case_ref propagato e prove chiave dai contributi verdetto.
        self.assertEqual(result["case_ref"], "TEST-SINTETICO")
        executive = result["executive"]
        self.assertEqual(executive["case_ref"], "TEST-SINTETICO")
        codes = [item["code"] for item in executive["key_evidence"]]
        self.assertEqual(codes[0], "WEB_NOINDEX")
        self.assertIn("darkweb", codes)
        self.assertNotIn("SRC_FAVICON_EVIDENCE", codes)
        points = {
            item["code"]: item["points"]
            for item in executive["key_evidence"]
        }
        self.assertEqual(points["WEB_NOINDEX"], 8)


class FakeInfra:
    """Infrastruttura sintetica: nome DNS che non risolve."""

    def http_fingerprint(self, domain):
        return error_result(
            "http_fingerprint",
            "Homepage non raggiungibile: errore DNS: il nome non si risolve",
            data={"attempts": [f"https://{domain}"]},
        )

    def favicon(self, domain):
        return error_result("favicon", "non raggiungibile")

    def regulators(self, domain):
        return ok_result("regulators", {})

    def domain_permutations(self, domain):
        return ok_result("domain_permutations", {"registered_found": []})

    def robots_sitemap(self, domain):
        return ok_result("robots_sitemap", {})

    def whois(self, domain):
        return error_result("whois", "risposta non riconoscibile")

    def dns(self, domain):
        return ok_result("dns", {
            kind: [] for kind in
            ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA")
        })

    def certificate_transparency(self, domain):
        return ok_result(
            "certificate_transparency",
            {"subdomains": [domain], "count": 1},
        )

    def wayback(self, domain):
        return ok_result("wayback", {"has_any_snapshot": False})

    def archived_homepage(self, domain):
        return error_result("archived_homepage", "nessuno snapshot")

    def virustotal(self, domain):
        return ok_result("virustotal", {})

    def otx(self, domain):
        return ok_result("otx", {})

    def urlscan_search(self, domain):
        return ok_result("urlscan_search", {})

    def abusech(self, domain):
        return ok_result("abusech", {})

    def email_auth(self, domain):
        return ok_result("email_auth", {})

    def hudsonrock_domain(self, domain):
        return ok_result("hudsonrock", {})

    def hunter(self, domain):
        return ok_result("hunter", {})


# hermetic_infrastructure_kwargs: FakeInfra sostituisce infrastruttura reale
class DnsQuickCloseTests(unittest.TestCase):
    def test_unresolved_dns_quick_close_skips_live_sources(self):
        scanner = DomainScanner(
            ScannerServices(infrastructure=FakeInfra())  # type: ignore[arg-type]
        )
        target = Target(
            raw="ce.alfa-sintetico.example",
            normalized="ce.alfa-sintetico.example",
            target_type=TargetType.DOMAIN,
        )
        started = time.monotonic()
        result = scanner.scan(target)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(result["dns_resolution"], "non_risolve")
        self.assertIn("quick_close", result)
        statuses = result["source_status"]
        for source in (
            "theharvester", "additional_pages", "js_analysis",
            "historical_urls", "domain_surface", "exposures",
            "web_search", "tls",
        ):
            self.assertEqual(statuses[source]["status"], "skipped", source)
            self.assertIn("chiusura rapida", statuses[source]["reason"])
        # Fonti passive storiche comunque raccolte, verdetto presente.
        self.assertEqual(statuses["virustotal"]["status"], "ok")
        self.assertIn("verdict", result)
        self.assertFalse(result.get("partial"))


class FakeChain:
    def __init__(self, text):
        self.text = text

    def complete(self, prompt, source_id="ai_insight"):
        return ok_result(
            source_id,
            {"analysis": self.text, "provider": "gemini",
             "model_used": "sintetico"},
        )


class AiAdvancedFallbackTests(unittest.TestCase):
    def test_unsupported_summary_salvages_valid_sections(self):
        data = {
            "mode": "pivot",
            "nodes": [{
                "target": "alfa-sintetico.example", "type": "domain",
                "verdict": _verdict(14),
            }],
            "network_verdict": {
                "verdict": "DA VERIFICARE", "score": 14,
                "reasons": ["copertura parziale sintetica"],
            },
        }
        payload = {
            # Sintesi con identificatore inventato: prima invalidava
            # l'intero schema su tutti i provider.
            "sintesi_caso": "Collegato a inventato.example dal 2020.",
            "sintesi_citazioni": ["network_verdict"],
            "confronto_fonti": [{
                "tema": "copertura",
                "osservazione": "Copertura parziale sintetica.",
                "citazioni": ["network_verdict"],
            }],
            "contraddizioni": "formato sbagliato",
            "risoluzione_entita": [],
            "prossimi_pivot": [],
            "controllo_qualita": [],
            "limiti": "limite in formato stringa",
        }
        result = advanced_analysis(
            FakeChain(json.dumps(payload)), data,
            reports={"alfa-sintetico.example": dict(SEED_REPORT)},
        )
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["sintesi_recuperata"])
        self.assertNotIn("inventato.example", result["sintesi_caso"])
        self.assertEqual(len(result["confronto_fonti"]), 1)
        self.assertEqual(result["contraddizioni"], [])
        self.assertEqual(result["limiti"], [])
        self.assertGreaterEqual(result["affermazioni_scartate"], 2)

    def test_no_valid_content_still_invalid(self):
        data = {
            "mode": "pivot",
            "nodes": [{
                "target": "alfa-sintetico.example", "type": "domain",
                "verdict": _verdict(14),
            }],
            "network_verdict": {
                "verdict": "DA VERIFICARE", "score": 14, "reasons": [],
            },
        }
        payload = {"sintesi_caso": "Inventato.example certo."}
        result = advanced_analysis(
            FakeChain(json.dumps(payload)), data, reports={},
        )
        self.assertEqual(result["status"], "error")


if __name__ == "__main__":
    unittest.main()
