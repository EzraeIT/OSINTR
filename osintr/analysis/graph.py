"""Grafo di evidenze: export, visualizzazione, metriche, ipotesi.

Complementare a ``correlation.py`` (che estrae fingerprint e trova
correlazioni): qui il grafo conserva evidenze e limitazioni, si
esporta in formati interoperabili, si visualizza e si misura con
interpretazione prudente.

Principio: due entita' NON sono collegate solo perche' compaiono
nello stesso grafo. Ogni arco richiede evidenza esplicita
(``evidence``) e una forza dichiarata; archi deboli o senza evidenza
vengono segnalati dal false-positive guard. Nessun I/O di rete.
"""

from __future__ import annotations

import csv
import html
import io
import json
import math
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

__all__ = [
    "EvidenceGraph",
    "GraphEdge",
    "GraphNode",
    "HypothesisManager",
    "analyze_clusters",
    "check_independent_sources",
    "correlation_score",
    "detect_contradictions",
    "export_graph_csv",
    "export_graph_graphml",
    "export_graph_json",
    "false_positive_guard",
    "network_metrics",
    "validate_link_evidence",
    "visualize_graph_html",
    "visualize_graph_svg",
]


def _require_text(value: Any, nome: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{nome} deve essere una stringa non vuota")
    return value.strip()


@dataclass(frozen=True)
class GraphNode:
    """Nodo del grafo: un'entita' con tipo e attributi."""

    node_id: str
    label: str
    kind: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.node_id.strip():
            raise ValueError("node_id non puo' essere vuoto")
        if not self.label.strip():
            raise ValueError("label non puo' essere vuoto")


@dataclass(frozen=True)
class GraphEdge:
    """Arco con evidenza esplicita: senza ``evidence`` e' solo un'ipotesi."""

    source: str
    target: str
    relation: str
    strength: float = 0.5
    evidence: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.source.strip() or not self.target.strip():
            raise ValueError("source e target non possono essere vuoti")
        if self.source == self.target:
            raise ValueError("un arco non puo' collegare un nodo a se stesso")
        if not self.relation.strip():
            raise ValueError("relation non puo' essere vuota")
        if not 0.0 <= self.strength <= 1.0:
            raise ValueError("strength deve essere tra 0 e 1")


class EvidenceGraph:
    """Grafo di evidenze in memoria."""

    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []

    def add_node(self, node: GraphNode) -> None:
        if not isinstance(node, GraphNode):
            raise ValueError("node deve essere GraphNode")
        self.nodes[node.node_id] = node

    def add_edge(self, edge: GraphEdge) -> None:
        if not isinstance(edge, GraphEdge):
            raise ValueError("edge deve essere GraphEdge")
        if edge.source not in self.nodes or edge.target not in self.nodes:
            raise ValueError("source e target devono essere nodi esistenti")
        self.edges.append(edge)

    def neighbors(self, node_id: str) -> list[str]:
        if node_id not in self.nodes:
            raise ValueError(f"nodo sconosciuto: {node_id!r}")
        out: list[str] = []
        for edge in self.edges:
            if edge.source == node_id and edge.target not in out:
                out.append(edge.target)
            elif edge.target == node_id and edge.source not in out:
                out.append(edge.source)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [{"node_id": n.node_id, "label": n.label, "kind": n.kind,
                       "attributes": dict(n.attributes)} for n in self.nodes.values()],
            "edges": [{"source": e.source, "target": e.target, "relation": e.relation,
                       "strength": e.strength, "evidence": list(e.evidence),
                       "sources": list(e.sources)} for e in self.edges],
            "note": "Un arco esiste solo se supportato da evidenza esplicita.",
        }


def export_graph_json(graph: EvidenceGraph) -> str:
    """Esporta il grafo in JSON (stringa)."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    return json.dumps(graph.to_dict(), indent=2, ensure_ascii=False)


def export_graph_csv(graph: EvidenceGraph) -> str:
    """Esporta la edge list in CSV (stringa)."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["source", "target", "relation", "strength", "evidence", "sources"])
    for edge in graph.edges:
        writer.writerow([edge.source, edge.target, edge.relation, edge.strength,
                         "; ".join(edge.evidence), "; ".join(edge.sources)])
    return buffer.getvalue()


def export_graph_graphml(graph: EvidenceGraph) -> str:
    """Esporta il grafo in GraphML (stringa XML, interoperabile)."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    root = ET.Element("graphml", {"xmlns": "http://graphml.graphdrawing.org/xmlns"})
    ET.SubElement(root, "key", {"id": "label", "for": "node", "attr.name": "label", "attr.type": "string"})
    ET.SubElement(root, "key", {"id": "relation", "for": "edge", "attr.name": "relation", "attr.type": "string"})
    graph_el = ET.SubElement(root, "graph", {"id": "evidence", "edgedefault": "undirected"})
    for node in graph.nodes.values():
        node_el = ET.SubElement(graph_el, "node", {"id": node.node_id})
        data = ET.SubElement(node_el, "data", {"key": "label"})
        data.text = node.label
    for i, edge in enumerate(graph.edges):
        edge_el = ET.SubElement(graph_el, "edge", {"id": f"e{i}", "source": edge.source, "target": edge.target})
        data = ET.SubElement(edge_el, "data", {"key": "relation"})
        data.text = edge.relation
    return ET.tostring(root, encoding="unicode")


def visualize_graph_html(graph: EvidenceGraph, title: str = "Grafo di evidenze") -> str:
    """Visualizzazione HTML semplice (lista nodi/archi, nessuna libreria)."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    nodes = "".join(f"<li><strong>{html.escape(n.label)}</strong> ({html.escape(n.kind or 'n/d')})</li>"
                    for n in graph.nodes.values())
    edges = "".join(
        f"<li>{html.escape(graph.nodes[e.source].label)} —{html.escape(e.relation)}→ "
        f"{html.escape(graph.nodes[e.target].label)} "
        f"(forza {e.strength}, evidenze: {len(e.evidence)})</li>" for e in graph.edges)
    return (f"<!DOCTYPE html><html lang=\"it\"><head><meta charset=\"utf-8\">"
            f"<title>{html.escape(title)}</title></head><body>"
            f"<h1>{html.escape(title)}</h1><h2>Nodi</h2><ul>{nodes}</ul>"
            f"<h2>Archi (solo con evidenza)</h2><ul>{edges}</ul>"
            f"<p>Due entita' non sono collegate solo perche' compaiono nello stesso grafo.</p>"
            f"</body></html>")


def visualize_graph_svg(graph: EvidenceGraph, width: int = 600, height: int = 400) -> str:
    """Visualizzazione SVG semplice: nodi su cerchio, archi come linee."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    if width <= 0 or height <= 0:
        raise ValueError("width e height devono essere positivi")
    if not graph.nodes:
        raise ValueError("il grafo non ha nodi")
    ids = list(graph.nodes)
    cx, cy = width / 2, height / 2
    radius = min(width, height) / 2 - 40
    pos: dict[str, tuple[float, float]] = {}
    for i, node_id in enumerate(ids):
        angle = 2 * math.pi * i / max(1, len(ids))
        pos[node_id] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">']
    for edge in graph.edges:
        x1, y1 = pos[edge.source]
        x2, y2 = pos[edge.target]
        parts.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#888" stroke-width="{1 + edge.strength * 3:.1f}"/>')
    for node_id in ids:
        x, y = pos[node_id]
        label = html.escape(graph.nodes[node_id].label)
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="18" fill="#4a90d9"/>'
                     f'<text x="{x:.1f}" y="{y + 4:.1f}" text-anchor="middle" font-size="10" fill="#fff">{label[:10]}</text>')
    parts.append("</svg>")
    return "".join(parts)


def analyze_clusters(graph: EvidenceGraph) -> list[dict[str, Any]]:
    """Componenti connesse del grafo (cluster descrittivi, non gruppi reali)."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        adjacency[edge.source].add(edge.target)
        adjacency[edge.target].add(edge.source)
    seen: set[str] = set()
    clusters: list[dict[str, Any]] = []
    for node_id in graph.nodes:
        if node_id in seen:
            continue
        component: set[str] = set()
        queue: deque[str] = deque([node_id])
        while queue:
            current = queue.popleft()
            if current in component:
                continue
            component.add(current)
            queue.extend(adjacency[current] - component)
        seen |= component
        clusters.append({"cluster_id": len(clusters) + 1, "nodes": sorted(component),
                         "size": len(component),
                         "note": "Cluster = connessione nel grafo, non prova di gruppo reale."})
    return clusters


def network_metrics(graph: EvidenceGraph) -> dict[str, Any]:
    """Metriche di rete con interpretazione prudente (gradi, densita')."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    n, m = len(graph.nodes), len(graph.edges)
    degrees = Counter()
    for edge in graph.edges:
        degrees[edge.source] += 1
        degrees[edge.target] += 1
    density = round(2 * m / (n * (n - 1)), 4) if n > 1 else 0.0
    return {
        "node_count": n,
        "edge_count": m,
        "density": density,
        "avg_degree": round(2 * m / n, 3) if n else 0.0,
        "degrees": dict(degrees),
        "most_connected": degrees.most_common(3) if degrees else [],
        "isolated_nodes": sorted(set(graph.nodes) - set(degrees)),
        "interpretation": "Grado alto = molte evidenze collegate, non importanza o colpevolezza.",
    }


def correlation_score(
    graph: EvidenceGraph, node_a: str, node_b: str
) -> dict[str, Any]:
    """Punteggio di correlazione tra due nodi: archi diretti + vicini comuni.

    0 se non collegati: l'assenza di arco significa assenza di evidenza,
    non assenza di relazione.
    """
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    if node_a not in graph.nodes or node_b not in graph.nodes:
        raise ValueError("entrambi i nodi devono esistere nel grafo")
    direct = [e for e in graph.edges
              if {e.source, e.target} == {node_a, node_b}]
    common = set(graph.neighbors(node_a)) & set(graph.neighbors(node_b))
    score = 0.0
    if direct:
        score += max(e.strength for e in direct)
    score += 0.1 * len(common)
    score = min(1.0, round(score, 3))
    return {"node_a": node_a, "node_b": node_b, "score": score,
            "direct_edges": len(direct),
            "common_neighbors": sorted(common),
            "linked": bool(direct),
            "note": "Punteggio basato solo su evidenze nel grafo."}


_ANTONYM_PAIRS = (
    ({"attivo", "attiva", "operativo"}, {"cessato", "cessata", "inattivo", "inattiva", "chiuso", "chiusa", "sciolto"}),
    ({"registrato", "registrata", "iscritto"}, {"cancellato", "cancellata", "radiato", "deregistrato"}),
    ({"presente", "esiste", "esistente"}, {"assente", "inesistente"}),
    ({"valido", "valida", "autorizzato", "autorizzata"}, {"invalido", "invalida", "non autorizzato", "revocato", "sospeso"}),
    ({"online", "raggiungibile"}, {"offline", "irraggiungibile"}),
    ({"stessa persona", "stesso soggetto"}, {"persona diversa", "soggetto diverso", "omonimo"}),
    ({"aperto", "aperta"}, {"chiuso", "chiusa"}),
)
_NEGATION_TOKENS = {"non", "not", "nega", "negato", "contraddice", "falso", "falsa", "mai"}


def _relation_tokens(relation: str) -> set[str]:
    from .executive import _fold

    return set(_fold(relation).split())


def detect_contradictions(graph: EvidenceGraph) -> list[dict[str, Any]]:
    """Contraddizioni: stesso paio di nodi, relazioni davvero opposte.

    Serve negazione dello stesso concetto (possiede / non possiede) o
    antonimi sullo stesso stato (attivo / cessato). Relazioni diverse
    non correlate sullo stesso paio (fornisce + non possiede) non sono
    una contraddizione.
    """

    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    by_pair: dict[frozenset, list[GraphEdge]] = defaultdict(list)
    for edge in graph.edges:
        by_pair[frozenset((edge.source, edge.target))].append(edge)
    contradictions: list[dict[str, Any]] = []
    for pair, edges in by_pair.items():
        relations = sorted({e.relation.strip().lower() for e in edges if e.relation.strip()})
        token_sets = [_relation_tokens(relation) for relation in relations]
        issue = ""
        for i, left in enumerate(token_sets):
            for right in token_sets[i + 1:]:
                left_neg = bool(left & _NEGATION_TOKENS)
                right_neg = bool(right & _NEGATION_TOKENS)
                shared = (left - _NEGATION_TOKENS) & (right - _NEGATION_TOKENS)
                if left_neg != right_neg and shared:
                    issue = "relazioni affermate e negate tra gli stessi nodi"
                for positive, negative in _ANTONYM_PAIRS:
                    left_folded = " ".join(sorted(left))
                    right_folded = " ".join(sorted(right))
                    def _hits(words: set[str], tokens: set[str], folded: str) -> bool:
                        return any(
                            (word in folded) if " " in word else (word in tokens)
                            for word in words
                        )
                    if (_hits(positive, left, left_folded) and _hits(negative, right, right_folded)) or (
                        _hits(negative, left, left_folded) and _hits(positive, right, right_folded)
                    ):
                        issue = "stati opposti dichiarati tra gli stessi nodi"
                if issue:
                    break
            if issue:
                break
        if issue:
            contradictions.append({"nodes": sorted(pair),
                                   "relations": relations,
                                   "issue": issue})
    return contradictions


def _independent_family_count(sources: Any) -> tuple[int, list[str]]:
    from .executive import _NON_EVIDENCE_FAMILIES, source_families

    families = source_families(list(sources or ())) - _NON_EVIDENCE_FAMILIES
    return len(families), sorted(families)


def check_independent_sources(graph: EvidenceGraph) -> dict[str, Any]:
    """Verifica che ogni arco abbia almeno 2 famiglie di fonti distinte.

    Alias della stessa catena (RDAP/WHOIS, sito/homepage, stesso host
    URL) contano una volta; input utente/report interno non corroborano.
    """

    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    weak: list[dict[str, Any]] = []
    for edge in graph.edges:
        count, families = _independent_family_count(edge.sources)
        if count < 2:
            weak.append({"source": edge.source, "target": edge.target,
                         "relation": edge.relation,
                         "source_count": count,
                         "source_families": families,
                         "issue": "meno di 2 fonti indipendenti"})
    return {"total_edges": len(graph.edges), "weak_edges": weak,
            "weak_count": len(weak),
            "all_independently_sourced": not weak}


def validate_link_evidence(edge: GraphEdge) -> dict[str, Any]:
    """Valida l'evidenza di un arco: presenza, forza, fonti."""

    if not isinstance(edge, GraphEdge):
        raise ValueError("edge deve essere GraphEdge")
    issues: list[str] = []
    if not edge.evidence:
        issues.append("nessuna evidenza dichiarata")
    if not edge.sources:
        issues.append("nessuna fonte dichiarata")
    if edge.strength < 0.3:
        issues.append("forza bassa: arco debole")
    count, families = _independent_family_count(edge.sources)
    return {"valid": not issues, "issues": issues,
            "evidence_count": len(set(edge.evidence)),
            "source_count": count,
            "source_families": families}


def false_positive_guard(
    graph: EvidenceGraph, min_strength: float = 0.3, require_evidence: bool = True
) -> dict[str, Any]:
    """Filtra archi a rischio falso positivo: deboli o senza evidenza."""
    if not isinstance(graph, EvidenceGraph):
        raise ValueError("graph deve essere EvidenceGraph")
    if not 0.0 <= min_strength <= 1.0:
        raise ValueError("min_strength deve essere tra 0 e 1")
    kept, removed = [], []
    for edge in graph.edges:
        if edge.strength < min_strength or (require_evidence and not edge.evidence):
            removed.append({"source": edge.source, "target": edge.target,
                            "relation": edge.relation, "strength": edge.strength,
                            "reason": "forza sotto soglia o evidenza assente"})
        else:
            kept.append(edge)
    return {"kept_edges": len(kept), "removed_edges": removed,
            "removed_count": len(removed),
            "note": "Gli archi rimossi restano ipotesi, non collegamenti provati."}


class HypothesisManager:
    """Gestione di ipotesi con stato (proposta/confermata/rifiutata) e evidenze."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def add(self, hypothesis_id: str, text: str, evidence: Sequence[str] = ()) -> None:
        hypothesis_id = _require_text(hypothesis_id, "hypothesis_id")
        text = _require_text(text, "text")
        if hypothesis_id in self._items:
            raise ValueError(f"ipotesi duplicata: {hypothesis_id!r}")
        self._items[hypothesis_id] = {"id": hypothesis_id, "text": text,
                                      "status": "proposta", "evidence": list(evidence)}

    def set_status(self, hypothesis_id: str, status: str) -> None:
        if hypothesis_id not in self._items:
            raise ValueError(f"ipotesi sconosciuta: {hypothesis_id!r}")
        if status not in ("proposta", "confermata", "rifiutata", "in_verifica"):
            raise ValueError(f"status non valido: {status!r}")
        self._items[hypothesis_id]["status"] = status

    def add_evidence(self, hypothesis_id: str, evidence: str) -> None:
        if hypothesis_id not in self._items:
            raise ValueError(f"ipotesi sconosciuta: {hypothesis_id!r}")
        self._items[hypothesis_id]["evidence"].append(_require_text(evidence, "evidence"))

    def list_all(self) -> list[dict[str, Any]]:
        return [dict(v, evidence=list(v["evidence"])) for v in self._items.values()]

    def by_status(self, status: str) -> list[dict[str, Any]]:
        return [h for h in self.list_all() if h["status"] == status]
