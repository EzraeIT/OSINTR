"""Regressioni v0.18.29: sanzioni/PEP/watchlist anti-omonimia.

Solo entita' sintetiche. Un match fuzzy per nome non attribuisce
l'identita': generico/debole/conflitto/PEP = 0 punti.
"""

import math
import unittest

from osintr.analysis.risk_datasets import RiskDataset, validate_dataset
from osintr.analysis.verdict import _finding_points, compute_verdict
from osintr.analysis.watchlist import (
    assess_watchlist_candidate,
    assess_watchlist_matches,
)
from osintr.sources.regulators import RegulatorsSource
from osintr.sources.registries import RegistrySources
from osintr.sources.web_content import WebContentConfig, WebContentSources
from osintr.use_cases.scan_case import scan_findings
from tests.test_providers_mock import FAKE_KEY, FakeHttp


class TestWatchlistAssessment(unittest.TestCase):
    def test_generic_exact_name_is_weak_zero_points(self):
        result = assess_watchlist_matches(
            "Global Trading",
            [{"name": "Global Trading", "source": "OFAC SDN", "type": "Entity"}],
        )
        self.assertEqual(result["strongest_classification"], "weak_homonymy")
        self.assertEqual(result["points"], 0)
        self.assertFalse(result["identity_assertion"])

    def test_distinctive_exact_with_country_and_type_probable(self):
        result = assess_watchlist_matches(
            "Alfa Beta Sintetica",
            [{
                "name": "Alfa Beta Sintetica", "datasets": ["ofac_sdn"],
                "type": "Company", "countries": ["IT"],
            }],
            country="IT", entity_type="organizzazione",
        )
        self.assertEqual(result["strongest_classification"], "probable")
        self.assertEqual(result["points"], 15)

    def test_pep_is_context_not_sanction(self):
        result = assess_watchlist_matches(
            "Alfa Beta Sintetica",
            [{
                "name": "Alfa Beta Sintetica", "topics": ["role.pep"],
                "type": "Person",
            }],
            entity_type="persona",
        )
        self.assertEqual(result["strongest_category"], "pep")
        self.assertEqual(result["strongest_classification"], "pep_context")
        self.assertEqual(result["points"], 0)

    def test_sanctions_and_pep_topics_stay_sanctions(self):
        item = assess_watchlist_candidate(
            "Alfa Beta Sintetica",
            {
                "name": "Alfa Beta Sintetica",
                "topics": ["role.pep", "sanction"], "type": "Person",
            },
            entity_type="persona",
        )
        self.assertEqual(item["category"], "sanctions")
        self.assertGreater(item["points"], 0)

    def test_dob_conflict_likely_homonym_zero(self):
        item = assess_watchlist_candidate(
            "Alfa Beta Sintetica",
            {
                "name": "Alfa Beta Sintetica", "datasets": ["ofac_sdn"],
                "type": "Person", "date_of_birth": "1970-01-02",
            },
            entity_type="persona", date_of_birth="1990-03-04",
        )
        self.assertEqual(item["classification"], "conflict_likely_homonym")
        self.assertEqual(item["points"], 0)

    def test_identifier_exact_corroborated(self):
        item = assess_watchlist_candidate(
            "Nome Diverso Sintetico",
            {
                "name": "Alfa Beta Sintetica", "datasets": ["ofac_sdn"],
                "type": "Company",
                "identifiers": [{"type": "lei", "value": "SYNTHETIC123"}],
            },
            identifiers=[{"type": "lei", "value": "synthetic-123"}],
        )
        self.assertEqual(item["classification"], "corroborated")
        self.assertEqual(item["points"], 30)

    def test_provider_score_nan_and_low_score_do_not_upgrade(self):
        for score in (math.nan, math.inf, True, "bad"):
            item = assess_watchlist_candidate(
                "Global Trading",
                {"name": "Global Trading", "source": "OFAC SDN",
                 "score": score},
            )
            self.assertEqual(item["classification"], "weak_homonymy")
            self.assertIsNone(item["provider_score"])
        low = assess_watchlist_candidate(
            "Alfa Beta Sintetica",
            {"name": "Alfa Beta Sintetica", "datasets": ["ofac_sdn"],
             "score": 0.2},
        )
        self.assertEqual(low["classification"], "weak_homonymy")

    def test_multiple_distinct_exact_names_ambiguous(self):
        result = assess_watchlist_matches(
            "Alfa Beta Sintetica",
            [
                {"id": "synthetic-1", "name": "Alfa Beta Sintetica",
                 "datasets": ["ofac_sdn"], "type": "Company",
                 "countries": ["IT"]},
                {"id": "synthetic-2", "name": "Alfa Beta Sintetica",
                 "datasets": ["eu_fsf"], "type": "Company",
                 "countries": ["IT"]},
            ],
            country="IT", entity_type="organizzazione",
        )
        self.assertTrue(result["ambiguous_homonymy"])
        self.assertEqual(result["strongest_classification"], "possible")
        self.assertEqual(result["points"], 8)

    def test_duplicates_deduped(self):
        candidate = {"id": "synthetic-1", "name": "Alfa Beta Sintetica",
                     "datasets": ["ofac_sdn"]}
        result = assess_watchlist_matches(
            "Alfa Beta Sintetica", [candidate, dict(candidate)]
        )
        self.assertEqual(result["match_count"], 1)


class TestProviders(unittest.TestCase):
    def test_opensanctions_parses_pep_properties(self):
        http = FakeHttp()
        http.add(
            "https://api.opensanctions.org/match/default",
            {"responses": {"q1": {"results": [{
                "id": "synthetic-pep", "caption": "Alfa Beta Sintetica",
                "schema": "Person", "score": 0.99, "match": True,
                "datasets": ["synthetic_peps"],
                "properties": {
                    "topics": ["role.pep"], "country": ["IT"],
                    "birthDate": ["1980-01-01"],
                },
            }]}}},
        )
        result = RegistrySources(http).opensanctions(
            "Alfa Beta Sintetica", FAKE_KEY,
            country="IT", entity_type="persona",
            date_of_birth="1980-01-01",
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["strongest_category"], "pep")
        self.assertEqual(result.data["points"], 0)

    def test_csl_generic_fuzzy_zero_points(self):
        http = FakeHttp()
        http.add(
            "https://data.trade.gov/consolidated_screening_list/v1/search",
            {"results": [{
                "entity_number": "synthetic-1", "name": "Global Trading",
                "source": "OFAC SDN", "programs": ["SDN"], "type": "Entity",
                "addresses": [{"country": "US"}],
            }]},
            exact=False,
        )
        sources = WebContentSources(
            http, WebContentConfig(trade_gov_api_key=FAKE_KEY)
        )
        result = sources.sanctions_screening(
            "Global Trading", country="IT", entity_type="organizzazione"
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["strongest_classification"], "weak_homonymy")
        self.assertEqual(result.data["points"], 0)

    def test_malformed_payloads_error_not_crash(self):
        http = FakeHttp()
        http.add(
            "https://api.opensanctions.org/match/default",
            {"responses": {"q1": {"results": "bad"}}},
        )
        result = RegistrySources(http).opensanctions("Alfa Sintetica", FAKE_KEY)
        self.assertEqual(result.status.status, "error")


class TestVerdictIntegration(unittest.TestCase):
    def test_dynamic_points_capped_and_zero(self):
        self.assertEqual(_finding_points({
            "code": "ENT_SANCTION_MATCH",
            "params": {"watchlist_points": 999},
        }), 30)
        self.assertEqual(_finding_points({
            "code": "INF_SANCTIONS_NAME",
            "params": {"watchlist_points": 0},
        }), 0)

    def test_legacy_scan_reclassified_weak(self):
        findings = scan_findings({
            "discovered_company_analysis": {"piva": {"IT00000000000": {
                "registry": {"name": "Global Trading"},
                "sanctions_screening": {
                    "match_count": 1,
                    "matches": [{"name": "Global Trading",
                                 "source": "OFAC SDN", "type": "Entity"}],
                },
            }}}
        })
        sanctions = [f for f in findings if f.code == "INF_SANCTIONS_NAME"]
        self.assertEqual(len(sanctions), 1)
        self.assertEqual(sanctions[0].params["watchlist_points"], 0)
        self.assertEqual(sanctions[0].severity, "info")

    def test_icij_generic_long_token_zero(self):
        verdict = compute_verdict({
            "type": "company_name", "target": "International",
            "icij": {"query": "International", "matches": [{
                "name": "International Synthetic", "type": "Entity",
                "score": 99, "match": True,
            }]},
            "source_status": {"web_search": {"status": "ok"}},
        })
        self.assertNotIn("icij", str(verdict.get("score_breakdown")).lower())

    def test_regulator_legacy_generic_zero_domain_exact_strong(self):
        generic = compute_verdict({
            "type": "domain", "target": "sintetico.example",
            "regulators": {
                "query": "Global Trading",
                "non_compliant": [{
                    "name": "Global Trading Synthetic",
                    "website": "https://altro.example",
                    "authority": "Autorita Sintetica",
                }],
            },
            "source_status": {"whois": {"status": "ok"}},
        })
        self.assertNotIn(
            "regulator_warning", str(generic.get("score_breakdown"))
        )
        exact = compute_verdict({
            "type": "domain", "target": "sintetico.example",
            "regulators": {
                "query": "sintetico.example",
                "non_compliant": [{
                    "name": "Alfa Beta Sintetica",
                    "website": "https://sintetico.example",
                    "authority": "Autorita Sintetica",
                }],
            },
            "source_status": {"whois": {"status": "ok"}},
        })
        self.assertIn("regulator_warning", str(exact.get("score_breakdown")))


class TestRiskDatasetPep(unittest.TestCase):
    def test_pep_category_and_classification(self):
        dataset = validate_dataset({
            "schema_version": 1,
            "updated_at": "2026-12-15T00:00:00+00:00",
            "sources": [{
                "id": "synthetic-pep", "name": "PEP sintetico",
                "publisher": "Fonte sintetica",
                "url": "https://example.invalid/pep",
                "retrieved_at": "2026-12-15",
            }],
            "entries": [{
                "name": "Alfa Beta Sintetica", "aliases": [],
                "entity_type": "persona", "category": "pep",
                "source_id": "synthetic-pep", "source_entry_id": "1",
                "source_url": "https://example.invalid/pep",
                "retrieved_at": "2026-12-15", "confidence": 0.9,
                "identifiers": [], "date_of_birth": "1980-01-01",
                "countries": ["IT"], "program": "PEP sintetico",
                "listing_date": "2026-01-01", "status": "attivo",
                "notes": "",
            }],
        })
        self.assertIsInstance(dataset, RiskDataset)
        report = dataset.match(
            "Alfa Beta Sintetica", country="IT", entity_type="persona",
            date_of_birth="1980-01-01",
        )
        self.assertEqual(report.matches[0].classification, "pep_context")
        self.assertEqual(report.matches[0].points, 0)
        self.assertFalse(report.to_dict()["corrispondenze"][0]["identita_attribuita"])


if __name__ == "__main__":
    unittest.main()
