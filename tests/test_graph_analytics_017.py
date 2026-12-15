"""v0.17 parte B: analitica grafo (centralita'/cluster/percorsi prova).

Solo stdlib, offline, valori noti calcolati a mano. Nessuna dipendenza
obbligatoria: networkx non deve servire.
"""

import unittest

from osintr.analysis.graph_analytics import (
    analyze_correlations,
    analyze_graph,
    centrality,
    clusters,
    connected_components,
    render_graph_analytics,
    shortest_evidence_path,
)


def _model(nodes, edges, **node_kwargs):
    return {
        "nodes": [
            {"id": n, "label": n, "type": "domain", "kind": "entity", **node_kwargs}
            for n in nodes
        ],
        "edges": [
            {"source": a, "target": b, "kind": "pivot", **(kw or {})}
            for a, b, *rest in edges
            for kw in [rest[0] if rest else {}]
        ],
    }


class CentralityTests(unittest.TestCase):
    def test_path_graph_known_values(self):
        rows = {r["id"]: r for r in centrality(_model("abcd", [("a", "b"), ("b", "c"), ("c", "d")]))}
        self.assertEqual(rows["b"]["degree"], 2)
        self.assertAlmostEqual(rows["b"]["betweenness"], 2 / 3, places=5)
        self.assertAlmostEqual(rows["c"]["betweenness"], 2 / 3, places=5)
        self.assertEqual(rows["a"]["betweenness"], 0.0)
        self.assertAlmostEqual(rows["b"]["closeness"], 0.75, places=5)
        self.assertAlmostEqual(rows["a"]["closeness"], 0.5, places=5)
        self.assertAlmostEqual(rows["a"]["degree_centrality"], 1 / 3, places=5)

    def test_star_center_dominates(self):
        model = _model("abcde", [("a", "b"), ("a", "c"), ("a", "d"), ("a", "e")])
        rows = centrality(model)
        self.assertEqual(rows[0]["id"], "a")
        self.assertEqual(rows[0]["degree"], 4)
        self.assertAlmostEqual(rows[0]["betweenness"], 1.0, places=5)
        self.assertAlmostEqual(rows[0]["closeness"], 1.0, places=5)

    def test_complete_graph_no_betweenness(self):
        nodes = "abcd"
        edges = [(a, b) for i, a in enumerate(nodes) for b in nodes[i + 1:]]
        for row in centrality(_model(nodes, edges)):
            self.assertEqual(row["betweenness"], 0.0)
            self.assertAlmostEqual(row["closeness"], 1.0, places=5)

    def test_disconnected_closeness_penalised_and_isolated_zero(self):
        model = _model("abcx", [("a", "b"), ("b", "c")])
        rows = {r["id"]: r for r in centrality(model)}
        self.assertEqual(rows["x"]["closeness"], 0.0)
        self.assertEqual(rows["x"]["reachable"], 0)
        # Wasserman-Faust: b raggiunge 2/3 nodi a distanza media 1.
        self.assertAlmostEqual(rows["b"]["closeness"], 2 / 3, places=5)

    def test_weighted_degree_uses_strength(self):
        model = _model(
            "abc",
            [("a", "b", {"strength": "strong"}), ("a", "c", {"strength": "weak"})],
        )
        row = {r["id"]: r for r in centrality(model)}["a"]
        self.assertAlmostEqual(row["weighted_degree"], 1.35, places=5)

    def test_empty_and_single_node(self):
        self.assertEqual(centrality({"nodes": [], "edges": []}), [])
        rows = centrality(_model("a", []))
        self.assertEqual(rows[0]["degree_centrality"], 0.0)
        analysis = analyze_graph({"nodes": [], "edges": []})
        self.assertEqual(analysis["node_count"], 0)
        self.assertEqual(analysis["modularity"], 0.0)


class ComponentsClustersTests(unittest.TestCase):
    def test_components_sorted_with_targets_and_density(self):
        model = {
            "nodes": [
                {"id": "a", "label": "a.com", "kind": "target", "type": "domain"},
                {"id": "b", "label": "b.com", "kind": "target", "type": "domain"},
                {"id": "x", "label": "id@x", "kind": "identifier", "type": "email"},
                {"id": "iso", "label": "iso.com", "kind": "entity", "type": "domain"},
            ],
            "edges": [
                {"source": "a", "target": "x", "kind": "correlation"},
                {"source": "b", "target": "x", "kind": "correlation"},
            ],
        }
        components = connected_components(model)
        self.assertEqual([c["size"] for c in components], [3, 1])
        self.assertEqual(components[0]["targets"], ["a.com", "b.com"])
        self.assertTrue(components[1]["isolated"])

    def test_two_triangles_bridge_separates_clusters(self):
        model = _model(
            "abcdef",
            [("a", "b"), ("b", "c"), ("a", "c"),
             ("d", "e"), ("e", "f"), ("d", "f"), ("c", "d")],
        )
        found = clusters(model)
        self.assertEqual(
            sorted(sorted(c["labels"]) for c in found),
            [["a", "b", "c"], ["d", "e", "f"]],
        )
        self.assertAlmostEqual(found[0]["modularity"], 0.357143, places=5)

    def test_clusters_partition_and_deterministic(self):
        model = _model("abcde", [("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")])
        first, second = clusters(model), clusters(model)
        self.assertEqual(first, second)
        members = [label for c in first for label in c["labels"]]
        self.assertEqual(sorted(members), list("abcde"))

    def test_articulation_and_bridge_edges(self):
        model = _model(
            "abcdef",
            [("a", "b"), ("b", "c"), ("a", "c"),
             ("d", "e"), ("e", "f"), ("d", "f"), ("c", "d")],
        )
        analysis = analyze_graph(model)
        self.assertEqual(
            [p["label"] for p in analysis["articulation_points"]], ["c", "d"]
        )
        self.assertEqual(len(analysis["bridge_edges"]), 1)
        self.assertEqual(analysis["bridge_edges"][0]["source_label"], "c")

    def test_parallel_edges_are_not_bridges(self):
        model = _model("ab", [("a", "b"), ("a", "b")])
        analysis = analyze_graph(model)
        self.assertEqual(analysis["bridge_edges"], [])
        self.assertEqual(analysis["edge_count"], 2)
        row = {r["id"]: r for r in analysis["centrality"]}["a"]
        self.assertEqual(row["degree"], 1)  # vicini unici, non archi

    def test_implicit_nodes_and_self_loops_declared(self):
        model = {
            "nodes": [{"id": "a", "label": "a"}],
            "edges": [
                {"source": "a", "target": "ghost"},
                {"source": "a", "target": "a"},
            ],
        }
        analysis = analyze_graph(model)
        self.assertEqual(analysis["node_count"], 2)
        self.assertTrue(any("impliciti" in w for w in analysis["warnings"]))
        self.assertTrue(any("auto-archi" in w for w in analysis["warnings"]))

    def test_exclude_case_container_node(self):
        model = {
            "nodes": [
                {"id": "caso", "label": "CASO-1", "kind": "case", "type": "caso"},
                {"id": "a", "label": "a.com", "kind": "target", "type": "domain"},
                {"id": "b", "label": "b.com", "kind": "target", "type": "domain"},
            ],
            "edges": [
                {"source": "caso", "target": "a", "kind": "case"},
                {"source": "caso", "target": "b", "kind": "case"},
            ],
        }
        analysis = analyze_graph(model, exclude_kinds=("case",))
        self.assertEqual(analysis["node_count"], 2)
        self.assertEqual(analysis["component_count"], 2)
        self.assertTrue(any("contenitore" in w for w in analysis["warnings"]))

    def test_limits_declare_non_ownership(self):
        analysis = analyze_graph(_model("ab", [("a", "b")]))
        text = " ".join(analysis["limits"])
        self.assertIn("non provano stesso proprietario", text)
        self.assertIn("omonimia", text)
        rendered = render_graph_analytics(analysis)
        self.assertIn("non prova di proprieta", rendered)
        self.assertIn("Limiti:", rendered)


class EvidencePathTests(unittest.TestCase):
    def _correlation_model(self):
        return {
            "nodes": [
                {"id": "a", "label": "a.com", "kind": "target", "type": "domain"},
                {"id": "b", "label": "b.com", "kind": "target", "type": "domain"},
                {"id": "x", "label": "id@x.example", "kind": "identifier", "type": "email"},
                {"id": "iso", "label": "iso.com", "kind": "entity", "type": "domain"},
            ],
            "edges": [
                {"source": "a", "target": "x", "kind": "correlation",
                 "strength": "strong", "confidence": "alta",
                 "label": "email", "reason": "email condivisa",
                 "provenance": "footer a.com"},
                {"source": "b", "target": "x", "kind": "correlation",
                 "strength": "weak", "label": "email",
                 "reason": "email in WHOIS", "provenance": "whois b.com"},
            ],
        }

    def test_shortest_path_with_provenance_and_weakest_link(self):
        path = shortest_evidence_path(self._correlation_model(), "a.com", "b.com")
        self.assertTrue(path["found"])
        self.assertEqual(path["hops"], 2)
        self.assertEqual(path["labels"], ["a.com", "id@x.example", "b.com"])
        self.assertEqual(path["weakest_strength"], "debole")
        self.assertIn("debole", path["overall_strength"])
        self.assertEqual(path["steps"][0]["provenance"], "footer a.com")
        self.assertEqual(path["steps"][0]["direction"], "originale")
        self.assertEqual(
            path["steps"][1]["direction"], "inversa rispetto alla provenienza"
        )
        self.assertIn("non e' prova di stesso proprietario", path["reason"])

    def test_tie_break_prefers_stronger_weakest_link(self):
        # Due percorsi di 2 archi: via x debole, via y forte.
        model = _model(
            ["s", "t", "x", "y"],
            [("s", "x", {"strength": "weak"}), ("x", "t", {"strength": "strong"}),
             ("s", "y", {"strength": "strong"}), ("y", "t", {"strength": "strong"})],
        )
        path = shortest_evidence_path(model, "s", "t")
        self.assertEqual(path["labels"], ["s", "y", "t"])
        self.assertEqual(path["weakest_strength"], "forte")

    def test_shorter_weak_beats_longer_strong_but_declares_it(self):
        model = _model(
            ["s", "t", "y", "z"],
            [("s", "t", {"strength": "weak"}),
             ("s", "y", {"strength": "strong"}),
             ("y", "z", {"strength": "strong"}),
             ("z", "t", {"strength": "strong"})],
        )
        path = shortest_evidence_path(model, "s", "t")
        self.assertEqual(path["hops"], 1)
        self.assertEqual(path["weakest_strength"], "debole")

    def test_disconnected_unknown_ambiguous_and_same_node(self):
        model = self._correlation_model()
        disconnected = shortest_evidence_path(model, "a.com", "iso.com")
        self.assertFalse(disconnected["found"])
        self.assertIn("componenti diverse", disconnected["reason"])
        unknown = shortest_evidence_path(model, "a.com", "mai-visto.com")
        self.assertFalse(unknown["found"])
        self.assertIn("non presente", unknown["reason"])
        same = shortest_evidence_path(model, "a.com", "a")
        self.assertTrue(same["found"])
        self.assertEqual(same["hops"], 0)
        ambiguous_model = {
            "nodes": [
                {"id": "p1", "label": "Mario Rossi", "type": "person"},
                {"id": "p2", "label": "Mario Rossi", "type": "person"},
                {"id": "a", "label": "a.com", "type": "domain"},
            ],
            "edges": [{"source": "a", "target": "p1"}],
        }
        ambiguous = shortest_evidence_path(ambiguous_model, "a.com", "Mario Rossi")
        self.assertFalse(ambiguous["found"])
        self.assertIn("ambiguo", ambiguous["reason"])
        self.assertEqual(sorted(ambiguous["candidates"]), ["p1", "p2"])

    def test_max_hops_reports_real_distance(self):
        model = _model("abcd", [("a", "b"), ("b", "c"), ("c", "d")])
        path = shortest_evidence_path(model, "a", "d", max_hops=2)
        self.assertFalse(path["found"])
        self.assertEqual(path["shortest_hops"], 3)

    def test_parallel_edge_best_provenance_chosen(self):
        model = _model(
            "ab",
            [("a", "b", {"strength": "weak", "provenance": "whois"}),
             ("a", "b", {"strength": "strong", "provenance": "footer"})],
        )
        path = shortest_evidence_path(model, "a", "b")
        self.assertEqual(path["steps"][0]["strength_label"], "forte")
        self.assertEqual(path["steps"][0]["provenance"], "footer")
        self.assertEqual(path["steps"][0]["parallel_edges"], 2)


class CorrelationsInputTests(unittest.TestCase):
    def test_analyze_correlations_bipartite(self):
        correlations = [
            {"type": "email", "value": "id@x.example", "strength": "strong",
             "targets": ["a.com", "b.com"],
             "provenance": {"a.com": ["footer"], "b.com": ["whois"]},
             "reason": "email condivisa"},
            {"type": "telefono", "value": "+3906000", "strength": "weak",
             "targets": ["b.com", "c.com"], "reason": "telefono condiviso"},
        ]
        analysis = analyze_correlations(correlations, targets=["a.com", "b.com", "c.com"])
        self.assertEqual(analysis["target_count"], 3)
        self.assertEqual(analysis["component_count"], 1)
        top = analysis["top_central"][0]
        self.assertEqual(top["label"], "b.com")  # ponte tra i due identificatori
        self.assertGreater(top["betweenness"], 0)

    def test_nodes_edges_tuple_input(self):
        analysis = analyze_graph(
            [{"id": "a", "label": "a"}, {"id": "b", "label": "b"}],
            [{"source": "a", "target": "b", "strength": "forte"}],
        )
        self.assertEqual(analysis["strength_counts"], {"forte": 1})


if __name__ == "__main__":
    unittest.main()
