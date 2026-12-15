"""Analitica del grafo di correlazione (v0.17, parte B): solo stdlib.

Centralita' (degree, betweenness di Brandes, closeness di
Wasserman-Faust), componenti connesse, cluster (raggruppamento locale
a modularita', deterministico), nodi ponte/articolazione, archi ponte e
percorsi di prova piu' corti tra due nodi, con provenienza e forza di
ogni arco. Nessuna dipendenza obbligatoria: networkx NON viene usato,
anche se installato, cosi' i numeri sono identici su PC e su iSH.

Input atteso: il modello grafo di :mod:`osintr.analysis.graph_model`
(``{"nodes": [...], "edges": [...]}`` con archi
``source/target/kind/strength/confidence/label/reason/provenance``),
oppure ``(nodes, edges)``, oppure la lista di correlazioni di
:func:`osintr.analysis.correlation.find_correlations` tramite
:func:`analyze_correlations`.

Limiti onesti (dichiarati anche nell'output):

- il grafo e' trattato come NON orientato per centralita'/percorsi: la
  direzione originale dell'arco e' conservata in ogni passo del
  percorso, ma un collegamento resta percorribile nei due sensi
  perche' dichiara provenienza/identificatore condiviso;
- centralita', cluster e percorsi descrivono la struttura dei dati
  raccolti: NON provano stesso proprietario, controllo comune ne'
  illecito; un nodo centrale puo' essere solo l'identificatore piu'
  osservato (o il piu' generico);
- un percorso corto con archi deboli vale meno di uno piu' lungo con
  archi forti: per questo ogni percorso dichiara l'anello piu' debole
  e la forza complessiva e' limitata da esso;
- le persone restano soggette a omonimia.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Mapping, Sequence

__all__ = [
    "GRAPH_ANALYTICS_LIMITS",
    "analyze_correlations",
    "analyze_graph",
    "centrality",
    "clusters",
    "connected_components",
    "evidence_path",
    "find_evidence_path",
    "graph_analytics",
    "normalize_graph",
    "render_graph_analytics",
    "shortest_evidence_path",
]

GRAPH_ANALYTICS_LIMITS: tuple[str, ...] = (
    "Centralita', cluster e percorsi descrivono la struttura dei dati "
    "raccolti: non provano stesso proprietario, controllo comune ne' "
    "illecito.",
    "Un nodo centrale puo' essere solo l'identificatore piu' osservato "
    "o il piu' generico (infrastruttura condivisa, ufficio condiviso): "
    "la centralita' non e' una misura di colpevolezza.",
    "Un arco dichiara provenienza dei dati o identificatore condiviso; "
    "le persone restano soggette a omonimia.",
    "La forza di un percorso e' limitata dal suo anello piu' debole: "
    "un percorso corto con archi deboli non vale come una prova forte.",
    "Il grafo e' analizzato come non orientato; la direzione originale "
    "di ogni arco e' riportata nei passi del percorso.",
)

_MAX_EXACT_NODES = 2000

_STRENGTH_WEIGHTS = {
    "strong": 1.0,
    "forte": 1.0,
    "alta": 1.0,
    "high": 1.0,
    "medium": 0.65,
    "media": 0.65,
    "medio": 0.65,
    "weak": 0.35,
    "debole": 0.35,
    "bassa": 0.35,
    "low": 0.35,
}
_STRENGTH_LABELS = {1.0: "forte", 0.65: "media", 0.35: "debole"}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _text(value: Any) -> str:
    return str(value).strip() if value not in (None, "") else ""


def strength_weight(strength: Any) -> float:
    """Peso numerico di una forza dichiarata; ignota = 0.5 (dichiarato)."""

    return _STRENGTH_WEIGHTS.get(_text(strength).lower(), 0.5)


def strength_label(strength: Any) -> str:
    """Etichetta italiana normalizzata: forte/media/debole/non dichiarata."""

    weight = _STRENGTH_WEIGHTS.get(_text(strength).lower())
    if weight is None:
        return "non dichiarata"
    return _STRENGTH_LABELS[weight]


def _node_record(raw: Mapping[str, Any], implicit: bool = False) -> dict[str, Any]:
    node_id = _text(raw.get("id") or raw.get("label") or raw.get("target"))
    label = _text(raw.get("label") or raw.get("target") or node_id)
    score = raw.get("score")
    return {
        "id": node_id,
        "label": label,
        "type": _text(raw.get("type")) or "sconosciuto",
        "kind": _text(raw.get("kind")) or "entity",
        "verdict": _text(raw.get("verdict")) or None,
        "score": score if isinstance(score, (int, float)) else None,
        "scanned": bool(raw.get("scanned")),
        "provenance": _text(raw.get("provenance")),
        "confidence": _text(raw.get("confidence")),
        "implicit": implicit,
    }


def normalize_graph(
    model: Mapping[str, Any] | Sequence[Any] | None = None,
    edges: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Normalizza nodi/archi in una struttura interna deterministica.

    Accetta il modello grafo (dict con ``nodes``/``edges``) oppure
    ``normalize_graph(nodes, edges)``. Archi verso nodi non dichiarati
    creano nodi impliciti segnalati; auto-archi e archi senza estremi
    sono scartati e contati in ``warnings``. Gli archi paralleli tra la
    stessa coppia restano tutti in ``edges`` (la provenienza conta),
    ma l'adiacenza per le metriche conta i vicini una sola volta.
    """

    if isinstance(model, Mapping):
        raw_nodes = _values(model.get("nodes"))
        raw_edges = _values(model.get("edges")) if edges is None else list(edges)
    elif model is None:
        raw_nodes, raw_edges = [], list(edges or [])
    else:
        raw_nodes = list(model)
        raw_edges = list(edges or [])

    nodes: dict[str, dict[str, Any]] = {}
    for raw in raw_nodes:
        if isinstance(raw, Mapping):
            record = _node_record(raw)
        elif raw not in (None, ""):
            record = _node_record({"id": str(raw), "label": str(raw)})
        else:
            continue
        if not record["id"]:
            continue
        existing = nodes.get(record["id"])
        if existing is None:
            nodes[record["id"]] = record
        else:
            # Duplicato: completa solo i campi mancanti, mai sovrascrivere.
            for key, value in record.items():
                if existing.get(key) in (None, "", False) and value not in (
                    None,
                    "",
                    False,
                ):
                    existing[key] = value

    warnings: list[str] = []
    clean_edges: list[dict[str, Any]] = []
    self_loops = 0
    implicit = 0
    for raw in raw_edges:
        if not isinstance(raw, Mapping):
            continue
        source = _text(raw.get("source") or raw.get("from") or raw.get("a"))
        target = _text(raw.get("target") or raw.get("to") or raw.get("b"))
        if not source or not target:
            continue
        if source == target:
            self_loops += 1
            continue
        for endpoint in (source, target):
            if endpoint not in nodes:
                nodes[endpoint] = _node_record(
                    {"id": endpoint, "label": endpoint}, implicit=True
                )
                implicit += 1
        strength = _text(raw.get("strength"))
        clean_edges.append(
            {
                "source": source,
                "target": target,
                "kind": _text(raw.get("kind")) or "collegamento",
                "strength": strength,
                "strength_label": strength_label(strength),
                "strength_weight": strength_weight(strength),
                "confidence": _text(raw.get("confidence")),
                "label": _text(raw.get("label")),
                "reason": _text(raw.get("reason")),
                "provenance": _text(raw.get("provenance")),
            }
        )
    if self_loops:
        warnings.append(f"{self_loops} auto-archi ignorati nell'analisi.")
    if implicit:
        warnings.append(
            f"{implicit} nodi impliciti creati da archi verso nodi non "
            "dichiarati nel modello."
        )

    adjacency: dict[str, dict[str, list[dict[str, Any]]]] = {
        node_id: {} for node_id in nodes
    }
    for edge in clean_edges:
        adjacency[edge["source"]].setdefault(edge["target"], []).append(edge)
        adjacency[edge["target"]].setdefault(edge["source"], []).append(edge)

    return {
        "nodes": nodes,
        "edges": clean_edges,
        "adjacency": adjacency,
        "warnings": warnings,
    }


def _check_size(graph: Mapping[str, Any]) -> None:
    count = len(graph["nodes"])
    if count > _MAX_EXACT_NODES:
        raise ValueError(
            f"grafo troppo grande per l'analisi esatta ({count} nodi, "
            f"limite {_MAX_EXACT_NODES}): ridurre il modello (il modello "
            "grafo osintr e' limitato a 300 nodi)."
        )


def _bfs_distances(
    adjacency: Mapping[str, Mapping[str, Any]], start: str
) -> dict[str, int]:
    distances = {start: 0}
    queue: deque[str] = deque([start])
    while queue:
        current = queue.popleft()
        for neighbour in adjacency.get(current, {}):
            if neighbour not in distances:
                distances[neighbour] = distances[current] + 1
                queue.append(neighbour)
    return distances


def _betweenness(
    adjacency: Mapping[str, Mapping[str, Any]], node_ids: list[str]
) -> dict[str, float]:
    """Betweenness non orientata (Brandes), normalizzata in [0, 1]."""

    centrality_map = {node_id: 0.0 for node_id in node_ids}
    for source in node_ids:
        stack: list[str] = []
        predecessors: dict[str, list[str]] = {node_id: [] for node_id in node_ids}
        sigma = {node_id: 0.0 for node_id in node_ids}
        sigma[source] = 1.0
        distance = {node_id: -1 for node_id in node_ids}
        distance[source] = 0
        queue: deque[str] = deque([source])
        while queue:
            current = queue.popleft()
            stack.append(current)
            for neighbour in adjacency.get(current, {}):
                if distance[neighbour] < 0:
                    distance[neighbour] = distance[current] + 1
                    queue.append(neighbour)
                if distance[neighbour] == distance[current] + 1:
                    sigma[neighbour] += sigma[current]
                    predecessors[neighbour].append(current)
        delta = {node_id: 0.0 for node_id in node_ids}
        while stack:
            current = stack.pop()
            for predecessor in predecessors[current]:
                if sigma[current]:
                    delta[predecessor] += (sigma[predecessor] / sigma[current]) * (
                        1.0 + delta[current]
                    )
            if current != source:
                centrality_map[current] += delta[current]
    count = len(node_ids)
    if count > 2:
        # Grafo non orientato: ogni coppia e' contata due volte.
        scale = 1.0 / ((count - 1) * (count - 2))
        for node_id in centrality_map:
            centrality_map[node_id] *= scale
    else:
        for node_id in centrality_map:
            centrality_map[node_id] = 0.0
    return centrality_map


def centrality(
    model: Mapping[str, Any] | Sequence[Any] | None = None,
    edges: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Metriche per nodo, ordinate per betweenness poi degree.

    Ogni riga: ``id, label, type, kind, verdict, score, degree,
    weighted_degree, degree_centrality, betweenness, closeness,
    reachable``. La closeness usa la correzione Wasserman-Faust, cosi'
    resta definita (e penalizza) anche con componenti separate.
    """

    graph = normalize_graph(model, edges)
    _check_size(graph)
    nodes: dict[str, dict[str, Any]] = graph["nodes"]
    adjacency = graph["adjacency"]
    node_ids = sorted(nodes)
    count = len(node_ids)
    betweenness = _betweenness(adjacency, node_ids)
    rows: list[dict[str, Any]] = []
    for node_id in node_ids:
        neighbours = adjacency.get(node_id, {})
        degree = len(neighbours)
        weighted = sum(
            max(edge["strength_weight"] for edge in parallel)
            for parallel in neighbours.values()
        )
        distances = _bfs_distances(adjacency, node_id)
        reachable = len(distances) - 1
        total_distance = sum(distances.values())
        if reachable and total_distance and count > 1:
            closeness = (reachable / (count - 1)) * (reachable / total_distance)
        else:
            closeness = 0.0
        node = nodes[node_id]
        rows.append(
            {
                "id": node_id,
                "label": node["label"],
                "type": node["type"],
                "kind": node["kind"],
                "verdict": node["verdict"],
                "score": node["score"],
                "scanned": node["scanned"],
                "degree": degree,
                "weighted_degree": round(weighted, 4),
                "degree_centrality": round(degree / (count - 1), 6)
                if count > 1
                else 0.0,
                "betweenness": round(betweenness[node_id], 6),
                "closeness": round(closeness, 6),
                "reachable": reachable,
            }
        )
    rows.sort(
        key=lambda row: (
            -row["betweenness"],
            -row["degree"],
            -row["closeness"],
            row["label"].lower(),
            row["id"],
        )
    )
    return rows


def _components_of(graph: Mapping[str, Any]) -> list[list[str]]:
    adjacency = graph["adjacency"]
    seen: set[str] = set()
    components: list[list[str]] = []
    for node_id in sorted(graph["nodes"]):
        if node_id in seen:
            continue
        members = sorted(_bfs_distances(adjacency, node_id))
        seen.update(members)
        components.append(members)
    components.sort(key=lambda members: (-len(members), members))
    return components


def connected_components(
    model: Mapping[str, Any] | Sequence[Any] | None = None,
    edges: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Componenti connesse (non orientate), dalla piu' grande."""

    graph = normalize_graph(model, edges)
    return _describe_groups(graph, _components_of(graph), "componente")


def _describe_groups(
    graph: Mapping[str, Any], groups: list[list[str]], prefix: str
) -> list[dict[str, Any]]:
    nodes: dict[str, dict[str, Any]] = graph["nodes"]
    adjacency = graph["adjacency"]
    described: list[dict[str, Any]] = []
    for index, members in enumerate(groups, start=1):
        member_set = set(members)
        internal = sum(
            1
            for member in members
            for neighbour in adjacency.get(member, {})
            if neighbour in member_set and member < neighbour
        )
        size = len(members)
        described.append(
            {
                "id": f"{prefix}-{index}",
                "size": size,
                "members": [
                    {
                        "id": member,
                        "label": nodes[member]["label"],
                        "type": nodes[member]["type"],
                        "kind": nodes[member]["kind"],
                    }
                    for member in members
                ],
                "labels": [nodes[member]["label"] for member in members],
                "targets": [
                    nodes[member]["label"]
                    for member in members
                    if nodes[member]["kind"] == "target"
                ],
                "internal_edges": internal,
                "density": round(2 * internal / (size * (size - 1)), 6)
                if size > 1
                else 0.0,
                "isolated": size == 1,
            }
        )
    return described


def _modularity(
    adjacency: Mapping[str, Mapping[str, Any]],
    assignment: Mapping[str, int],
) -> float:
    total = sum(len(neighbours) for neighbours in adjacency.values()) / 2
    if not total:
        return 0.0
    degrees = {node_id: len(n) for node_id, n in adjacency.items()}
    quality = 0.0
    for node_id, neighbours in adjacency.items():
        # Termine i=j della formula (A_ii=0): senza, una sola comunita'
        # con tutti i nodi darebbe Q>0 invece di Q=0.
        quality -= degrees[node_id] ** 2 / (2 * total)
        for neighbour in neighbours:
            if assignment.get(node_id) == assignment.get(neighbour):
                quality += 1.0 - degrees[node_id] * degrees[neighbour] / (2 * total)
    return quality / (2 * total)


def _cluster_assignment(graph: Mapping[str, Any]) -> dict[str, int]:
    """Raggruppamento locale a modularita' (un livello Louvain).

    Deterministico: nodi visitati in ordine alfabetico di id, pareggi
    risolti con l'etichetta di cluster piu' piccola. I nodi isolati
    restano cluster singoli: nessun raggruppamento inventato.
    """

    adjacency = graph["adjacency"]
    node_ids = sorted(graph["nodes"])
    assignment = {node_id: index for index, node_id in enumerate(node_ids)}
    total = sum(len(n) for n in adjacency.values()) / 2
    if not total:
        return assignment
    degrees = {node_id: len(adjacency[node_id]) for node_id in node_ids}
    community_degree: dict[int, int] = {
        assignment[node_id]: degrees[node_id] for node_id in node_ids
    }
    for _ in range(50):
        moved = False
        for node_id in node_ids:
            if not degrees[node_id]:
                continue
            current = assignment[node_id]
            weights: dict[int, int] = {}
            for neighbour in adjacency[node_id]:
                label = assignment[neighbour]
                weights[label] = weights.get(label, 0) + 1
            community_degree[current] -= degrees[node_id]

            def gain(label: int) -> float:
                return weights.get(label, 0) - community_degree.get(
                    label, 0
                ) * degrees[node_id] / (2 * total)

            best_label = min(
                set(weights) | {current}, key=lambda label: (-gain(label), label)
            )
            if best_label != current and gain(best_label) > gain(current) + 1e-12:
                assignment[node_id] = best_label
                moved = True
            community_degree[assignment[node_id]] = (
                community_degree.get(assignment[node_id], 0) + degrees[node_id]
            )
        if not moved:
            break
    return assignment


def clusters(
    model: Mapping[str, Any] | Sequence[Any] | None = None,
    edges: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Cluster a modularita' con modularita' complessiva dichiarata."""

    graph = normalize_graph(model, edges)
    _check_size(graph)
    return _clusters_of(graph)


def _clusters_of(graph: Mapping[str, Any]) -> list[dict[str, Any]]:
    assignment = _cluster_assignment(graph)
    grouped: dict[int, list[str]] = {}
    for node_id, label in assignment.items():
        grouped.setdefault(label, []).append(node_id)
    groups = sorted(
        (sorted(members) for members in grouped.values()),
        key=lambda members: (-len(members), members),
    )
    described = _describe_groups(graph, groups, "cluster")
    quality = round(_modularity(graph["adjacency"], assignment), 6)
    for group in described:
        group["modularity"] = quality
    return described


def _articulation_and_bridges(
    graph: Mapping[str, Any],
) -> tuple[list[str], list[tuple[str, str]]]:
    """Nodi di articolazione e archi ponte (DFS iterativa, Tarjan)."""

    adjacency = graph["adjacency"]
    discovery: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    articulation: set[str] = set()
    bridges: list[tuple[str, str]] = []
    timer = 0
    for root in sorted(graph["nodes"]):
        if root in discovery:
            continue
        parent[root] = None
        root_children = 0
        stack: list[tuple[str, Any]] = [(root, iter(sorted(adjacency[root])))]
        discovery[root] = low[root] = timer
        timer += 1
        while stack:
            node_id, neighbours = stack[-1]
            advanced = False
            for neighbour in neighbours:
                if neighbour not in discovery:
                    parent[neighbour] = node_id
                    if node_id == root:
                        root_children += 1
                    discovery[neighbour] = low[neighbour] = timer
                    timer += 1
                    stack.append(
                        (neighbour, iter(sorted(adjacency[neighbour])))
                    )
                    advanced = True
                    break
                if neighbour != parent.get(node_id):
                    low[node_id] = min(low[node_id], discovery[neighbour])
            if advanced:
                continue
            stack.pop()
            parent_id = parent.get(node_id)
            if parent_id is not None:
                low[parent_id] = min(low[parent_id], low[node_id])
                if low[node_id] > discovery[parent_id]:
                    # Ponte solo se non ci sono archi paralleli.
                    if len(adjacency[parent_id][node_id]) == 1:
                        bridges.append(tuple(sorted((parent_id, node_id))))
                if parent_id != root and low[node_id] >= discovery[parent_id]:
                    articulation.add(parent_id)
        if root_children > 1:
            articulation.add(root)
    return sorted(articulation), sorted(set(bridges))


def analyze_graph(
    model: Mapping[str, Any] | Sequence[Any] | None = None,
    edges: Sequence[Mapping[str, Any]] | None = None,
    *,
    top_n: int = 10,
    exclude_kinds: Sequence[str] = (),
) -> dict[str, Any]:
    """Analisi completa del grafo, pronta per JSON/report/CLI.

    Restituisce conteggi, centralita' (tutte le righe in
    ``centrality``, le prime ``top_n`` in ``top_central``),
    componenti, cluster con modularita', nodi di articolazione,
    archi ponte, distribuzione delle forze e limiti dichiarati.
    ``exclude_kinds`` rimuove nodi contenitore (es. ``"case"``: il
    nodo caso collega tutti i target per costruzione e falserebbe
    centralita' e cluster) dichiarandolo in ``warnings``.
    """

    graph = normalize_graph(model, edges)
    if exclude_kinds:
        excluded = {
            node_id
            for node_id, node in graph["nodes"].items()
            if node["kind"] in set(exclude_kinds)
        }
        if excluded:
            graph = normalize_graph(
                [n for n in graph["nodes"].values() if n["id"] not in excluded],
                [
                    e
                    for e in graph["edges"]
                    if e["source"] not in excluded and e["target"] not in excluded
                ],
            )
            graph["warnings"] = list(graph["warnings"]) + [
                f"{len(excluded)} nodi contenitore esclusi dall'analitica "
                f"(kind: {', '.join(sorted(set(exclude_kinds)))}): "
                "collegano i target per costruzione, non per evidenza."
            ]
            # centrality() qui sotto ri-normalizza da model/edges: per
            # rispettare l'esclusione le si passa il grafo filtrato.
            model = {
                "nodes": list(graph["nodes"].values()),
                "edges": graph["edges"],
            }
            edges = None
    _check_size(graph)
    nodes: dict[str, dict[str, Any]] = graph["nodes"]
    rows = centrality(model, edges) if nodes else []
    components = _describe_groups(graph, _components_of(graph), "componente")
    cluster_rows = _clusters_of(graph)
    articulation, bridges = _articulation_and_bridges(graph)
    strength_counts: dict[str, int] = {}
    for edge in graph["edges"]:
        label = edge["strength_label"]
        strength_counts[label] = strength_counts.get(label, 0) + 1
    limit = max(0, int(top_n))
    return {
        "node_count": len(nodes),
        "edge_count": len(graph["edges"]),
        "target_count": sum(1 for n in nodes.values() if n["kind"] == "target"),
        "isolated_count": sum(1 for c in components if c["isolated"]),
        "component_count": len(components),
        "cluster_count": len(cluster_rows),
        "modularity": cluster_rows[0]["modularity"] if cluster_rows else 0.0,
        "strength_counts": strength_counts,
        "centrality": rows,
        "top_central": rows[:limit],
        "components": components,
        "clusters": cluster_rows,
        "articulation_points": [
            {"id": node_id, "label": nodes[node_id]["label"]}
            for node_id in articulation
        ],
        "bridge_edges": [
            {
                "source": source,
                "target": target,
                "source_label": nodes[source]["label"],
                "target_label": nodes[target]["label"],
            }
            for source, target in bridges
        ],
        "warnings": graph["warnings"],
        "limits": list(GRAPH_ANALYTICS_LIMITS),
        "method": (
            "degree/betweenness (Brandes)/closeness (Wasserman-Faust) su "
            "grafo non orientato, cluster a modularita' deterministici, "
            "solo libreria standard (nessuna dipendenza obbligatoria)"
        ),
    }


graph_analytics = analyze_graph


def analyze_correlations(
    correlations: Sequence[Mapping[str, Any]],
    targets: Sequence[str] | None = None,
    *,
    top_n: int = 10,
) -> dict[str, Any]:
    """Analisi dal solo elenco correlazioni (grafo target-identificatore)."""

    nodes: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(node_id: str, label: str, node_type: str, kind: str) -> None:
        if node_id and node_id not in seen:
            seen.add(node_id)
            nodes.append(
                {"id": node_id, "label": label, "type": node_type, "kind": kind}
            )

    for target in targets or []:
        add(f"target:{target}", str(target), "target", "target")
    edges: list[dict[str, Any]] = []
    for corr in correlations or []:
        if not isinstance(corr, Mapping):
            continue
        corr_type = _text(corr.get("type")) or "identificatore"
        value = _text(corr.get("value")) or corr_type
        ident_id = f"ident:{corr_type}:{value}"
        add(ident_id, value, corr_type, "identifier")
        provenance = corr.get("provenance")
        for target in _values(corr.get("targets")):
            target_text = str(target)
            add(f"target:{target_text}", target_text, "target", "target")
            source_text = ""
            if isinstance(provenance, Mapping):
                source_text = ", ".join(
                    str(item) for item in _values(provenance.get(target_text))
                )
            edges.append(
                {
                    "source": f"target:{target_text}",
                    "target": ident_id,
                    "kind": "correlation",
                    "strength": _text(corr.get("strength")),
                    "label": corr_type,
                    "reason": _text(corr.get("reason")),
                    "provenance": source_text or "correlazione multi-target",
                }
            )
    return analyze_graph({"nodes": nodes, "edges": edges}, top_n=top_n)


def _resolve_node(
    graph: Mapping[str, Any], query: Any
) -> tuple[str | None, list[str]]:
    """Risolve id o etichetta esatta (case-insensitive); ritorna candidati."""

    text = _text(query)
    nodes: dict[str, dict[str, Any]] = graph["nodes"]
    if text in nodes:
        return text, [text]
    lowered = text.lower()
    matches = sorted(
        node_id
        for node_id, node in nodes.items()
        if node["label"].lower() == lowered or node_id.lower() == lowered
    )
    if len(matches) == 1:
        return matches[0], matches
    return None, matches


def _best_edge(parallel: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    """Arco parallelo migliore: forza, poi provenienza dichiarata."""

    return max(
        parallel,
        key=lambda edge: (
            edge["strength_weight"],
            bool(edge["provenance"]),
            bool(edge["reason"]),
            edge["label"],
        ),
    )


def shortest_evidence_path(
    model: Mapping[str, Any] | Sequence[Any] | None,
    source: Any,
    target: Any,
    *,
    edges: Sequence[Mapping[str, Any]] | None = None,
    max_hops: int | None = None,
) -> dict[str, Any]:
    """Percorso di prova piu' corto (in archi) tra due nodi.

    ``source``/``target`` accettano id o etichetta esatta. A parita' di
    lunghezza vince il percorso con anello piu' debole piu' forte, poi
    con forza media maggiore (ricerca per livelli con potatura dei
    prefissi dominati). Ogni passo dichiara tipo, forza, confidenza,
    motivo, provenienza e direzione originale dell'arco. Se i nodi
    sono in componenti diverse, o sconosciuti/ambigui, restituisce
    ``found=False`` con il motivo: nessun percorso inventato.
    """

    graph = normalize_graph(model, edges)
    _check_size(graph)
    nodes: dict[str, dict[str, Any]] = graph["nodes"]
    base: dict[str, Any] = {
        "found": False,
        "source_query": _text(source),
        "target_query": _text(target),
        "hops": None,
        "nodes": [],
        "labels": [],
        "steps": [],
        "weakest_strength": None,
        "overall_strength": None,
        "limits": list(GRAPH_ANALYTICS_LIMITS),
    }
    source_id, source_candidates = _resolve_node(graph, source)
    target_id, target_candidates = _resolve_node(graph, target)
    for query, resolved, candidates in (
        (source, source_id, source_candidates),
        (target, target_id, target_candidates),
    ):
        if resolved is None:
            if candidates:
                base["reason"] = (
                    f"nodo ambiguo {_text(query)!r}: corrisponde a "
                    + ", ".join(
                        f"{nodes[c]['label']} ({c})" for c in candidates
                    )
                    + "; usare l'id esatto"
                )
                base["candidates"] = candidates
            else:
                base["reason"] = f"nodo non presente nel grafo: {_text(query)!r}"
            return base
    assert source_id is not None and target_id is not None
    base["source"] = {"id": source_id, "label": nodes[source_id]["label"]}
    base["target"] = {"id": target_id, "label": nodes[target_id]["label"]}
    if source_id == target_id:
        base.update(
            found=True,
            hops=0,
            nodes=[source_id],
            labels=[nodes[source_id]["label"]],
            weakest_strength=None,
            overall_strength="stesso nodo",
            reason="origine e destinazione coincidono: nessun arco percorso",
        )
        return base
    if max_hops is not None and max_hops < 1:
        base["reason"] = "max_hops deve essere almeno 1"
        return base

    adjacency = graph["adjacency"]
    # Stato: (anello piu' debole, forza totale, percorso). BFS per
    # livelli: il primo livello che raggiunge la destinazione e' il
    # piu' corto; dentro il livello si tiene il prefisso migliore.
    # Stato per nodo: (weakest, totale, percorso tuple)
    frontier: dict[str, tuple[float, float, tuple[str, ...]]] = {
        source_id: (1.0, 0.0, (source_id,))
    }
    visited_at: dict[str, int] = {source_id: 0}
    best: tuple[float, float, tuple[str, ...]] | None = None
    level = 0
    while frontier and best is None:
        level += 1
        if max_hops is not None and level > max_hops:
            break
        next_frontier: dict[str, tuple[float, float, tuple[str, ...]]] = {}
        for node_id in sorted(frontier):
            weakest, total, path = frontier[node_id]
            neighbours = sorted(
                adjacency.get(node_id, {}),
                key=lambda n: (
                    -_best_edge(adjacency[node_id][n])["strength_weight"],
                    n,
                ),
            )
            for neighbour in neighbours:
                if neighbour in path:
                    continue
                if visited_at.get(neighbour, level) < level:
                    continue
                edge = _best_edge(adjacency[node_id][neighbour])
                candidate = (
                    min(weakest, edge["strength_weight"]),
                    total + edge["strength_weight"],
                    path + (neighbour,),
                )
                current = next_frontier.get(neighbour)
                if current is None or candidate[:2] > current[:2] or (
                    candidate[:2] == current[:2] and candidate[2] < current[2]
                ):
                    next_frontier[neighbour] = candidate
        for neighbour in next_frontier:
            visited_at.setdefault(neighbour, level)
        if target_id in next_frontier:
            best = next_frontier[target_id]
        frontier = next_frontier

    if best is None:
        if max_hops is not None:
            distances = _bfs_distances(adjacency, source_id)
            if target_id in distances:
                base["reason"] = (
                    f"percorso esistente ma lungo {distances[target_id]} "
                    f"archi, oltre max_hops={max_hops}"
                )
                base["shortest_hops"] = distances[target_id]
                return base
        base["reason"] = (
            "nessun percorso nel grafo raccolto: i nodi stanno in "
            "componenti diverse (assenza di collegamento osservato, "
            "non prova di assenza di relazione)"
        )
        return base

    weakest, total, path = best
    steps: list[dict[str, Any]] = []
    for index in range(len(path) - 1):
        start, end = path[index], path[index + 1]
        edge = _best_edge(adjacency[start][end])
        steps.append(
            {
                "step": index + 1,
                "from_id": start,
                "from_label": nodes[start]["label"],
                "to_id": end,
                "to_label": nodes[end]["label"],
                "kind": edge["kind"],
                "label": edge["label"],
                "strength": edge["strength"],
                "strength_label": edge["strength_label"],
                "strength_weight": edge["strength_weight"],
                "confidence": edge["confidence"],
                "reason": edge["reason"],
                "provenance": edge["provenance"],
                "direction": (
                    "originale"
                    if edge["source"] == start and edge["target"] == end
                    else "inversa rispetto alla provenienza"
                ),
                "parallel_edges": len(adjacency[start][end]),
            }
        )
    hops = len(steps)
    weakest_label = _STRENGTH_LABELS.get(weakest, "non dichiarata")
    if weakest >= 1.0:
        overall = "forte (tutti gli archi forti)"
    elif weakest <= 0.35:
        overall = "debole (almeno un arco debole: anello limitante)"
    elif weakest < 0.65:
        overall = "non dichiarata (almeno un arco senza forza dichiarata)"
    else:
        overall = "media (nessun arco debole, non tutti forti)"
    base.update(
        found=True,
        hops=hops,
        nodes=list(path),
        labels=[nodes[node_id]["label"] for node_id in path],
        steps=steps,
        weakest_strength=weakest_label,
        weakest_weight=weakest,
        mean_strength_weight=round(total / hops, 4) if hops else None,
        overall_strength=overall,
        reason=(
            f"percorso piu' corto osservato: {hops} "
            f"{'arco' if hops == 1 else 'archi'}; forza complessiva "
            f"limitata dall'anello piu' debole ({weakest_label}). "
            "Collegamento da verificare: non e' prova di stesso "
            "proprietario."
        ),
    )
    return base


find_evidence_path = shortest_evidence_path
evidence_path = shortest_evidence_path


def render_graph_analytics(
    analysis: Mapping[str, Any], *, top_n: int = 10
) -> str:
    """Testo italiano per CLI dal risultato di :func:`analyze_graph`."""

    lines = [
        "ANALITICA GRAFO (struttura dei dati raccolti, non prova di "
        "proprieta' comune)",
        f"  nodi {analysis.get('node_count', 0)}, archi "
        f"{analysis.get('edge_count', 0)}, target "
        f"{analysis.get('target_count', 0)}, componenti "
        f"{analysis.get('component_count', 0)}, cluster "
        f"{analysis.get('cluster_count', 0)} (modularita' "
        f"{analysis.get('modularity', 0)})",
    ]
    rows = _values(analysis.get("centrality"))[: max(0, int(top_n))]
    if rows:
        lines.append("  Nodi piu' centrali (betweenness / degree / closeness):")
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            verdict = f" [{row['verdict']}]" if row.get("verdict") else ""
            lines.append(
                f"    - {row.get('label')} ({row.get('type')}){verdict}: "
                f"betweenness {row.get('betweenness')}, degree "
                f"{row.get('degree')}, closeness {row.get('closeness')}"
            )
    for group in _values(analysis.get("components")):
        if isinstance(group, Mapping) and group.get("size", 0) > 1:
            lines.append(
                f"  {group.get('id')}: {group.get('size')} nodi, target: "
                + (", ".join(group.get("targets") or []) or "nessuno")
            )
    articulation = _values(analysis.get("articulation_points"))
    if articulation:
        lines.append(
            "  Nodi ponte (rimuoverli separa il grafo): "
            + ", ".join(
                str(item.get("label"))
                for item in articulation
                if isinstance(item, Mapping)
            )
        )
    for warning in _values(analysis.get("warnings")):
        lines.append(f"  Avviso: {warning}")
    lines.append("  Limiti:")
    for limit in _values(analysis.get("limits")):
        lines.append(f"    - {limit}")
    return "\n".join(lines)
