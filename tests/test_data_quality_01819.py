"""Qualita' dati v0.18.19: dedup, famiglie fonte, contraddizioni.

Solo fixture sintetiche. Principio: duplicati e alias della stessa
catena di dati non sono prove indipendenti e non devono gonfiare
confidenza, letture entita' o punteggio.
"""

from __future__ import annotations

import unittest

from osintr.analysis.correlation import (
    _dedupe_person_correlations,
    _provisional_review,
)
from osintr.analysis.executive import (
    build_executive_summary,
    calibrate_evidence_confidence,
    resolve_entities,
    source_family,
)
from osintr.analysis.feed_ideas import _build_candidates, _Observation
from osintr.analysis.graph import (
    EvidenceGraph,
    GraphEdge,
    GraphNode,
    check_independent_sources,
    detect_contradictions,
)
from osintr.analysis.timeline_extract import merge_timelines
from osintr.analysis.verdict import compute_verdict

PHONE_A = "+55 11 90000-0001"
PHONE_B = "+5511900000001"


def _dup_correlations():
    return [
        {"type": "Telefono", "value": PHONE_A, "strength": "strong",
         "targets": ["alfa.example", "beta.example"],
         "provenance": {"alfa.example": ["registro"]}},
        {"type": "telefono", "value": PHONE_B, "strength": "strong",
         "targets": ["beta.example", "alfa.example"],
         "provenance": {"beta.example": ["sito"]}},
    ]


class TestSourceFamilies(unittest.TestCase):
    def test_aliases_same_chain_one_family(self):
        self.assertEqual(source_family("RDAP"), source_family("whois "))
        self.assertEqual(source_family("BrasilAPI"), source_family("Casa dos Dados"))
        self.assertEqual(source_family("sito"), source_family("homepage"))
        self.assertNotEqual(source_family("RDAP"), source_family("sito"))

    def test_claimed_groups_without_provenance_no_bonus(self):
        out = calibrate_evidence_confidence(
            {"confidence": "high", "independent_source_groups": 99})
        self.assertEqual(out["independent_source_groups"], 0)
        self.assertEqual(out["score"], 85)

    def test_alias_provenance_no_independence_bonus(self):
        out = calibrate_evidence_confidence({
            "confidence": "high",
            "provenance": {"a": ["RDAP"], "b": ["whois"]},
        })
        self.assertEqual(out["independent_source_groups"], 1)
        self.assertEqual(out["source_families"], ["registro_domini"])

    def test_distinct_families_bonus(self):
        out = calibrate_evidence_confidence({
            "confidence": "high",
            "provenance": {"a": ["registro", "sito"], "b": ["registro", "sito"]},
        })
        self.assertEqual(out["independent_source_groups"], 2)

    def test_contradictions_deduped_and_string_accepted(self):
        out = calibrate_evidence_confidence(
            {"confidence": "high", "contradictions": ["Stato diverso", " stato diverso ", ""]})
        self.assertEqual(len(out["contradictions"]), 1)
        self.assertEqual(out["score"], 77)
        single = calibrate_evidence_confidence(
            {"confidence": "high", "contradictions": "Stato diverso"})
        self.assertEqual(len(single["contradictions"]), 1)


class TestEntityDedup(unittest.TestCase):
    def test_duplicate_strong_is_one_link(self):
        entities = resolve_entities(_dup_correlations())
        self.assertEqual(len(entities), 1)
        entity = entities[0]
        self.assertEqual(len(entity["links"]), 1)
        self.assertEqual(entity["links"][0]["occurrences"], 2)
        self.assertIn("un identificatore forte", entity["reading"])
        # Provenienza unita: registro + sito = 2 famiglie.
        self.assertEqual(
            entity["links"][0]["confidence"]["independent_source_groups"], 2)

    def test_distinct_identifiers_stay_distinct(self):
        correlations = _dup_correlations() + [
            {"type": "Email", "value": "info@alfa.example", "strength": "strong",
             "targets": ["alfa.example", "beta.example"],
             "provenance": {"alfa.example": ["sito"]}},
        ]
        entity = resolve_entities(correlations)[0]
        self.assertEqual(len(entity["links"]), 2)
        self.assertIn("piu' identificatori forti", entity["reading"])

    def test_wallet_case_sensitive_not_merged(self):
        correlations = [
            {"type": "Wallet", "value": "AbC123synthetic", "strength": "strong",
             "targets": ["alfa.example", "beta.example"]},
            {"type": "Wallet", "value": "aBc123synthetic", "strength": "strong",
             "targets": ["alfa.example", "beta.example"]},
        ]
        entity = resolve_entities(correlations)[0]
        self.assertEqual(len(entity["links"]), 2)


class TestCorrelationDedupReview(unittest.TestCase):
    def test_other_duplicate_merges_provenance(self):
        merged = _dedupe_person_correlations([
            {"type": "Telefono", "value": PHONE_A, "targets": ["a", "b"],
             "provenance": {"a": ["registro"]}, "sources": ["registro"]},
            {"type": "Telefono", "value": PHONE_B, "targets": ["b", "a"],
             "provenance": {"b": ["sito"]}, "sources": ["sito"]},
        ])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["sources"], ["registro", "sito"])
        self.assertEqual(set(merged[0]["provenance"]), {"a", "b"})

    def test_review_independence_by_family(self):
        review = _provisional_review({
            "type": "Email", "value": "info@alfa.example",
            "targets": ["a", "b"],
            "provenance": {"a": ["RDAP", "sito"], "b": ["whois", "homepage"]},
        })
        self.assertEqual(review["independent_source_groups"], 2)
        user_only = _provisional_review({
            "type": "Email", "value": "info@alfa.example",
            "targets": ["a", "b"],
            "provenance": {"a": ["target fornito"], "b": ["report di scansione"]},
        })
        self.assertEqual(user_only["independent_source_groups"], 0)


class TestExecutiveQuality(unittest.TestCase):
    def test_duplicate_findings_not_in_key_evidence(self):
        summary = build_executive_summary({
            "findings": [
                {"code": "X1", "points": 10, "detail": "Stesso segnale",
                 "target": "alfa.example"},
            ] * 5 + [
                {"code": "Y1", "points": 9, "detail": "Altro segnale",
                 "target": "alfa.example"},
            ],
            "correlations": _dup_correlations(),
        })
        self.assertEqual([item["code"] for item in summary["key_evidence"]],
                         ["X1", "Y1"])
        quality = summary["data_quality"]
        self.assertEqual(quality["duplicate_findings_removed"], 4)
        self.assertEqual(quality["duplicate_correlations_removed"], 1)

    def test_contradictions_surface(self):
        summary = build_executive_summary({
            "findings": [{
                "code": "X1", "points": 10, "detail": "Segnale",
                "target": "alfa.example",
                "contradictions": ["Stato societario diverso tra fonti"],
            }],
        })
        self.assertEqual(len(summary["data_quality"]["contradictions"]), 1)
        self.assertTrue(any("contraddizioni" in text
                            for text in summary["uncertainties"]))


class TestGraphQuality(unittest.TestCase):
    def _graph(self, edges):
        graph = EvidenceGraph()
        for node in ("a", "b"):
            graph.add_node(GraphNode(node, node.upper()))
        for edge in edges:
            graph.add_edge(edge)
        return graph

    def test_alias_sources_not_independent(self):
        graph = self._graph([
            GraphEdge("a", "b", "collegato", 0.9, ["e"], ["RDAP", "whois"]),
        ])
        out = check_independent_sources(graph)
        self.assertFalse(out["all_independently_sourced"])
        self.assertEqual(out["weak_edges"][0]["source_count"], 1)

    def test_antonym_contradiction(self):
        graph = self._graph([
            GraphEdge("a", "b", "attivo", 0.9, ["e"], ["registro"]),
            GraphEdge("a", "b", "cessato", 0.9, ["e"], ["sito"]),
        ])
        self.assertEqual(len(detect_contradictions(graph)), 1)

    def test_unrelated_negation_not_contradiction(self):
        graph = self._graph([
            GraphEdge("a", "b", "fornisce", 0.9, ["e"], ["sito"]),
            GraphEdge("a", "b", "non possiede", 0.9, ["e"], ["registro"]),
        ])
        self.assertEqual(detect_contradictions(graph), [])


class TestVerdictDedup(unittest.TestCase):
    def test_formatting_variant_counts_once(self):
        finding = {"code": "SYNTH1", "severity": "medium", "confidence": "high",
                   "title": "Segnale sintetico", "detail": "Dettaglio uguale."}
        variant = dict(finding, title="  segnale sintetico ",
                       detail="dettaglio uguale")
        report = {
            "target": "alfa.example", "type": "domain",
            "target_normalized": "alfa.example",
            "findings": [finding, variant], "errors": [], "source_status": {},
        }
        verdict = compute_verdict(report)
        rows = verdict["score_breakdown"]["finding_contributions"]
        counted = [row for row in rows if row["code"] == "SYNTH1"]
        self.assertEqual(sum(row["counted_points"] for row in counted), 8)


class TestFeedTimelineDedup(unittest.TestCase):
    def test_same_platform_two_tools_not_independent(self):
        observations = [
            _Observation(source="sherlock", platform="piattaforma-x",
                         status="found", handle="utente-sintetico"),
            _Observation(source="maigret", platform="piattaforma-x",
                         status="found", handle="utente-sintetico"),
        ]
        candidates = _build_candidates(observations)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["independent_sources"], 1)

    def test_timeline_label_variants_merge(self):
        merged = merge_timelines(
            [{"date": "2024-01-01", "display_date": "2024-01-01",
              "label": "Dominio registrato", "target": "alfa.example",
              "source": "rdap"}],
            [{"date": "2024-01-01", "display_date": "2024-01-01",
              "label": "dominio  registrato", "target": "ALFA.example",
              "source": "whois"}],
        )
        self.assertEqual(len(merged), 1)
        self.assertEqual(set(merged[0]["sources"]), {"rdap", "whois"})


if __name__ == "__main__":
    unittest.main()
