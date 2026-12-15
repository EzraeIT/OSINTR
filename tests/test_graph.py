"""Test per osintr.analysis.graph. Solo stdlib, nessun network."""

from __future__ import annotations

import json
import unittest

from osintr.analysis.graph import (
    EvidenceGraph,
    GraphEdge,
    GraphNode,
    HypothesisManager,
    analyze_clusters,
    check_independent_sources,
    correlation_score,
    detect_contradictions,
    export_graph_csv,
    export_graph_graphml,
    export_graph_json,
    false_positive_guard,
    network_metrics,
    validate_link_evidence,
    visualize_graph_html,
    visualize_graph_svg,
)


def _graph():
    g = EvidenceGraph()
    for node_id, label in (("a", "Acme"), ("b", "Beta"), ("c", "Gamma"), ("d", "Delta")):
        g.add_node(GraphNode(node_id=node_id, label=label, kind="org"))
    g.add_edge(GraphEdge("a", "b", "fornisce", strength=0.9,
                         evidence=["contratto-1"], sources=["registro", "sito"]))
    g.add_edge(GraphEdge("b", "c", "collabora", strength=0.6,
                         evidence=["comunicato"], sources=["sito"]))
    g.add_edge(GraphEdge("a", "c", "collegato", strength=0.2, evidence=(), sources=("sito",)))
    return g


class TestGraphBasics(unittest.TestCase):
    def test_nodes_edges(self):
        g = _graph()
        self.assertEqual(len(g.nodes), 4)
        self.assertEqual(len(g.edges), 3)
        self.assertEqual(set(g.neighbors("b")), {"a", "c"})

    def test_edge_unknown_node(self):
        g = EvidenceGraph()
        g.add_node(GraphNode("a", "A"))
        with self.assertRaises(ValueError):
            g.add_edge(GraphEdge("a", "x", "rel"))

    def test_edge_self_loop(self):
        with self.assertRaises(ValueError):
            GraphEdge("a", "a", "rel")

    def test_edge_bad_strength(self):
        with self.assertRaises(ValueError):
            GraphEdge("a", "b", "rel", strength=1.5)

    def test_unknown_neighbor(self):
        with self.assertRaises(ValueError):
            _graph().neighbors("zzz")


class TestExportVisualize(unittest.TestCase):
    def test_json(self):
        data = json.loads(export_graph_json(_graph()))
        self.assertEqual(len(data["nodes"]), 4)
        self.assertEqual(len(data["edges"]), 3)

    def test_csv(self):
        csv_text = export_graph_csv(_graph())
        self.assertIn("source,target,relation", csv_text)
        self.assertIn("fornisce", csv_text)

    def test_graphml(self):
        xml = export_graph_graphml(_graph())
        self.assertIn("<graphml", xml)
        self.assertIn('id="a"', xml)

    def test_export_wrong_type(self):
        with self.assertRaises(ValueError):
            export_graph_json("no")

    def test_html(self):
        out = visualize_graph_html(_graph())
        self.assertIn("Acme", out)
        self.assertIn("non sono collegate solo", out)

    def test_svg(self):
        out = visualize_graph_svg(_graph())
        self.assertIn("<svg", out)
        self.assertIn("<circle", out)

    def test_svg_empty_graph(self):
        with self.assertRaises(ValueError):
            visualize_graph_svg(EvidenceGraph())


class TestClustersMetricsScore(unittest.TestCase):
    def test_clusters(self):
        clusters = analyze_clusters(_graph())
        self.assertEqual(len(clusters), 2)  # {a,b,c} e {d} isolato
        self.assertEqual(sorted(c["size"] for c in clusters), [1, 3])

    def test_metrics(self):
        out = network_metrics(_graph())
        self.assertEqual(out["node_count"], 4)
        self.assertEqual(out["edge_count"], 3)
        self.assertEqual(out["isolated_nodes"], ["d"])
        self.assertIn("non importanza", out["interpretation"])

    def test_metrics_empty(self):
        out = network_metrics(EvidenceGraph())
        self.assertEqual(out["node_count"], 0)

    def test_correlation_direct(self):
        out = correlation_score(_graph(), "a", "b")
        self.assertTrue(out["linked"])
        self.assertEqual(out["score"], 1.0)  # 0.9 + 0.1 vicino comune (c)

    def test_correlation_unlinked(self):
        out = correlation_score(_graph(), "a", "d")
        self.assertEqual(out["score"], 0.0)
        self.assertFalse(out["linked"])

    def test_correlation_unknown_node(self):
        with self.assertRaises(ValueError):
            correlation_score(_graph(), "a", "zzz")


class TestContradictionsSourcesGuard(unittest.TestCase):
    def test_contradiction(self):
        g = EvidenceGraph()
        g.add_node(GraphNode("a", "A"))
        g.add_node(GraphNode("b", "B"))
        g.add_edge(GraphEdge("a", "b", "possiede", evidence=["x"], sources=["s1"]))
        g.add_edge(GraphEdge("a", "b", "non possiede", evidence=["y"], sources=["s2"]))
        self.assertEqual(len(detect_contradictions(g)), 1)

    def test_no_contradiction(self):
        self.assertEqual(detect_contradictions(_graph()), [])

    def test_independent_sources(self):
        out = check_independent_sources(_graph())
        self.assertFalse(out["all_independently_sourced"])
        self.assertEqual(out["weak_count"], 2)

    def test_validate_link_no_evidence(self):
        out = validate_link_evidence(GraphEdge("a", "b", "rel", strength=0.8))
        self.assertFalse(out["valid"])

    def test_validate_link_good(self):
        out = validate_link_evidence(GraphEdge("a", "b", "rel", strength=0.8,
                                               evidence=["e1"], sources=["s1"]))
        self.assertTrue(out["valid"])

    def test_false_positive_guard(self):
        out = false_positive_guard(_graph(), min_strength=0.3)
        self.assertEqual(out["kept_edges"], 2)
        self.assertEqual(out["removed_count"], 1)

    def test_false_positive_guard_bad_threshold(self):
        with self.assertRaises(ValueError):
            false_positive_guard(_graph(), min_strength=2.0)


class TestHypotheses(unittest.TestCase):
    def test_add_and_status(self):
        hm = HypothesisManager()
        hm.add("h1", "Acme controlla Beta", evidence=["contratto-1"])
        hm.set_status("h1", "confermata")
        self.assertEqual(hm.by_status("confermata")[0]["id"], "h1")

    def test_duplicate(self):
        hm = HypothesisManager()
        hm.add("h1", "testo")
        with self.assertRaises(ValueError):
            hm.add("h1", "altro")

    def test_unknown_status_change(self):
        hm = HypothesisManager()
        with self.assertRaises(ValueError):
            hm.set_status("h9", "confermata")

    def test_bad_status(self):
        hm = HypothesisManager()
        hm.add("h1", "testo")
        with self.assertRaises(ValueError):
            hm.set_status("h1", "sicura")

    def test_add_evidence(self):
        hm = HypothesisManager()
        hm.add("h1", "testo")
        hm.add_evidence("h1", "nuova evidenza")
        self.assertEqual(len(hm.list_all()[0]["evidence"]), 1)

    def test_empty_text(self):
        with self.assertRaises(ValueError):
            HypothesisManager().add("h1", " ")


if __name__ == "__main__":
    unittest.main()
