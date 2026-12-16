"""Modello grafo normalizzato per report HTML ed export interoperabili.

Un solo modello intermedio alimenta grafo HTML, STIX 2.1, MISP, CSV e
JSONL: scansione singola, pivot, rete multi-target, caso locale e demo
vengono ridotti alla stessa struttura (nodi, archi, finding, timeline,
sintesi AI separata, riferimenti prove). Solo stdlib, nessuna rete.

Regole oneste ereditate dal resto del tool:
- un arco nel grafo dichiara provenienza/correlazione, NON prova di
  stesso proprietario o di illecito; le persone restano soggette a
  omonimia e lo si scrive nelle note del modello;
- i segreti non escono mai in chiaro: chiavi API, token, password e
  blocchi di chiave privata vengono mascherati in ogni stringa che
  entra nel modello (gli hash SHA-256 delle prove restano, sono
  riferimenti verificabili, non segreti);
- verdetto e ragioni sono quelli gia' calcolati dalle regole: questo
  modulo non ricalcola punteggi e non inventa collegamenti.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

MAX_NODES = 300
MAX_EDGES = 800
MAX_FINDINGS = 500
MAX_TIMELINE = 500
_TEXT_LIMIT = 600

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----", re.S),
     "[chiave privata redatta]"),
    (re.compile(r"\bsk-(?:live|test|proj|ant)?-?[A-Za-z0-9_\-]{16,}\b"), "[segreto redatto]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[segreto redatto]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"),
     "[token redatto]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redatto]"),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}"), "Basic [redatto]"),
    (re.compile(r"(?i)([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|refresh[_-]?token|id[_-]?token|secret|password|passwd|auth|session(?:id)?|signature|sig|code|x-amz-signature|x-amz-credential|x-goog-signature)=)[^&#\s\"']+"), r"\1[redatto]"),
    (re.compile(r"(?i)\b(cookie|set-cookie|x-api-key|api-key|apikey|x-goog-api-key|x-key|x-auth-token|proxy-authorization)(\s*[:=]\s*)[^\s;,]+"), r"\1\2[redatto]"),
    (re.compile(
        r"(?i)[\"']?\b([A-Z0-9_.-]*?(?:api[_-]?key|apikey|secret|password|passwd|access[_-]?token|"
        r"refresh[_-]?token|id[_-]?token|auth[_-]?token|private[_-]?key|sessionid|client[_-]?secret|"
        r"token|credential))\b[\"']?(\s*[:=]\s*)[\"']?([^\s\"',}]+)"
    ), r"\1\2[redatto]"),
)

_SECRET_KEYS = (
    "api_key", "apikey", "secret", "password", "passwd", "access_token",
    "auth_token", "private_key", "sessionid", "authorization", "cookie",
    "credential", "x-api-key", "api-key", "x-goog-api-key", "x-key",
    "refresh_token", "id_token", "client_secret", "proxy-authorization",
)
_KEEP_KEYS = ("sha256", "hash", "manifest", "fingerprint")


def redact_text(value: Any, limit: int = _TEXT_LIMIT) -> str:
    """Testo sicuro per HTML/export: segreti mascherati, lunghezza limitata."""

    text = str(value if value is not None else "")
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = text.strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def redact_obj(
    value: Any, _key: str = "", *, limit: int = 2000, _depth: int = 0
) -> Any:
    """Redazione ricorsiva: valori sotto chiavi sensibili mascherati.

    Oltre 32 livelli annidati il sottoalbero e' sostituito da un
    marcatore: input ostile/malformato non deve far esplodere la
    ricorsione ne' gli export a valle.
    """

    if _depth > 32:
        return "[troppo annidato]"
    key = _key.lower()
    if any(part in key for part in _SECRET_KEYS) and not any(
        part in key for part in _KEEP_KEYS
    ):
        return "[redatto]" if value not in (None, "", [], {}) else value
    if isinstance(value, Mapping):
        return {
            str(k): redact_obj(v, str(k), limit=limit, _depth=_depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            redact_obj(item, _key, limit=limit, _depth=_depth + 1)
            for item in value
        ]
    if isinstance(value, str):
        return redact_text(value, limit=limit)
    return value


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _node_id(kind: str, node_type: str, label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{kind}-{node_type}-{label}".lower()).strip("-")
    return slug[:120] or "nodo"


class _Builder:
    def __init__(self, title: str, kind: str) -> None:
        self.model: dict[str, Any] = {
            "title": redact_text(title, 200),
            "kind": kind,
            "generated_at": _now(),
            "case_ref": "",
            "analyst": "",
            "verdict": None,
            "nodes": [],
            "edges": [],
            "findings": [],
            "timeline": [],
            "ai": None,
            "evidence": [],
            "notes": [
                "Un collegamento nel grafo indica provenienza dei dati o "
                "identificatore condiviso: non e' prova di stesso "
                "proprietario ne' di illecito. Le persone restano "
                "soggette a omonimia.",
            ],
        }
        self._nodes: dict[str, dict[str, Any]] = {}
        self.truncated_nodes = 0
        self.truncated_edges = 0
        self._edges: set[tuple[str, str, str, str]] = set()

    def node(
        self,
        label: Any,
        node_type: str,
        kind: str = "entity",
        *,
        verdict: Mapping[str, Any] | None = None,
        provenance: str = "",
        confidence: str = "",
        scanned: bool = False,
        detail: Mapping[str, Any] | None = None,
    ) -> str:
        label_text = redact_text(label, 200)
        node_id = _node_id(kind, node_type, label_text)
        existing = self._nodes.get(node_id)
        if existing is None:
            if len(self._nodes) >= MAX_NODES:
                self.truncated_nodes += 1
                return node_id
            existing = {
                "id": node_id,
                "label": label_text,
                "type": node_type or "sconosciuto",
                "kind": kind,
                "scanned": scanned,
                "verdict": None,
                "score": None,
                "reasons": [],
                "provenance": redact_text(provenance, 300),
                "confidence": confidence,
                "detail": {},
            }
            self._nodes[node_id] = existing
            self.model["nodes"].append(existing)
        if scanned:
            existing["scanned"] = True
            existing["kind"] = "target"
        if verdict:
            existing["verdict"] = redact_text(verdict.get("verdict"), 60) or None
            score = verdict.get("score")
            existing["score"] = score if isinstance(score, (int, float)) else None
            existing["reasons"] = [
                redact_text(r, 400) for r in _values(verdict.get("reasons"))[:12]
            ]
        if provenance and not existing["provenance"]:
            existing["provenance"] = redact_text(provenance, 300)
        if confidence and not existing["confidence"]:
            existing["confidence"] = confidence
        if detail:
            for key, value in redact_obj(dict(detail)).items():
                if value not in (None, "", [], {}):
                    existing["detail"].setdefault(str(key), value)
        return node_id

    def edge(
        self,
        source: str,
        target: str,
        kind: str,
        *,
        strength: str = "",
        confidence: str = "",
        label: str = "",
        reason: str = "",
        provenance: str = "",
    ) -> None:
        if not source or not target or source == target:
            return
        key = (source, target, kind, label)
        if key in self._edges:
            return
        if len(self.model["edges"]) >= MAX_EDGES:
            self.truncated_edges += 1
            return
        self._edges.add(key)
        self.model["edges"].append(
            {
                "source": source,
                "target": target,
                "kind": kind,
                "strength": strength,
                "confidence": confidence,
                "label": redact_text(label, 200),
                "reason": redact_text(reason, 400),
                "provenance": redact_text(provenance, 300),
            }
        )

    def add_findings(self, target_label: str, report: Mapping[str, Any]) -> None:
        seen: set[tuple[str, str]] = set()
        containers: list[tuple[str, Any]] = [
            ("findings", report.get("findings")),
            ("site_findings", report.get("site_findings")),
        ]
        for section in ("email_forensics", "document_forensics", "exposures",
                        "domain_surface", "historical_urls", "js_analysis"):
            block = _mapping(report.get(section))
            if block:
                containers.append((section, block.get("findings")))
        for source, raw in containers:
            for item in _values(raw):
                if not isinstance(item, Mapping):
                    continue
                code = redact_text(item.get("code") or item.get("id") or "FINDING", 80)
                detail = redact_text(
                    item.get("detail") or item.get("description")
                    or item.get("message") or item.get("title") or "",
                    400,
                )
                if (code, detail) in seen:
                    continue
                seen.add((code, detail))
                if len(self.model["findings"]) >= MAX_FINDINGS:
                    return
                points = item.get("points")
                if isinstance(points, bool) or not isinstance(points, (int, float)) or points != points or points in (float("inf"), float("-inf")):
                    points = None
                self.model["findings"].append(
                    {
                        "target": redact_text(target_label, 200),
                        "code": code,
                        "severity": redact_text(item.get("severity") or "info", 30),
                        "confidence": redact_text(item.get("confidence") or "", 40),
                        "points": points,
                        "detail": detail,
                        # Fonte reale del finding; la sezione contenitore
                        # resta in provenance, non la sostituisce.
                        "source": redact_text(item.get("source") or source, 160),
                        "provenance": source,
                        "age_days": item.get("age_days") if isinstance(item.get("age_days"), (int, float)) and not isinstance(item.get("age_days"), bool) else None,
                    }
                )
        # Segnali del verdetto non gia' presenti come finding.
        verdict = _mapping(report.get("verdict"))
        for signal in _values(verdict.get("signals")):
            if not isinstance(signal, Mapping):
                continue
            code = redact_text(signal.get("code") or "SEGNALE", 80)
            detail = redact_text(signal.get("detail") or "", 400)
            if (code, detail) in seen or len(self.model["findings"]) >= MAX_FINDINGS:
                continue
            seen.add((code, detail))
            points = signal.get("points")
            if isinstance(points, bool) or not isinstance(points, (int, float)) or points != points or points in (float("inf"), float("-inf")):
                points = None
            self.model["findings"].append(
                {
                    "target": redact_text(target_label, 200),
                    "code": code,
                    "severity": "segnale",
                    "confidence": redact_text(signal.get("confidence") or "", 40),
                    "points": points,
                    "detail": detail,
                    "source": "verdict",
                    "provenance": "verdict.signals",
                }
            )

    def add_timeline(self, target_label: str, report: Mapping[str, Any]) -> None:
        events = report.get("timeline")
        if not isinstance(events, list):
            try:
                from .timeline_extract import extract_timeline

                events = extract_timeline(report)
            except Exception:
                events = []
        for event in _values(events):
            if not isinstance(event, Mapping):
                continue
            if len(self.model["timeline"]) >= MAX_TIMELINE:
                return
            self.model["timeline"].append(
                {
                    "date": redact_text(
                        event.get("date") or event.get("timestamp") or "", 60
                    ),
                    "label": redact_text(
                        event.get("label") or event.get("event")
                        or event.get("title") or "Evento",
                        300,
                    ),
                    "target": redact_text(
                        event.get("target") or target_label, 200
                    ),
                    "source": redact_text(event.get("source") or "", 240),
                    "sources": [redact_text(v, 160) for v in _values(event.get("sources"))],
                    "display_date": redact_text(event.get("display_date") or "", 60),
                    "precision": redact_text(event.get("precision") or "", 30),
                    "future": bool(event.get("future")),
                    # extract_timeline usa date_confidence: non perderla.
                    "date_confidence": redact_text(
                        event.get("date_confidence") or event.get("confidence") or "", 60
                    ),
                    "confidence": redact_text(
                        event.get("date_confidence") or event.get("confidence") or "", 60
                    ),
                }
            )

    def add_evidence(self, target_label: str, report: Mapping[str, Any]) -> None:
        bundle = _mapping(report.get("evidence_bundle"))
        if not bundle:
            return
        self.model["evidence"].append(
            {
                "target": redact_text(target_label, 200),
                "bundle_dir": redact_text(bundle.get("bundle_dir") or "", 400),
                "manifest": redact_text(bundle.get("manifest") or "", 400),
                "manifest_sha256": redact_text(
                    bundle.get("manifest_sha256") or "", 80
                ),
                "screenshot": redact_text(bundle.get("screenshot") or "", 120),
            }
        )

    def add_ai(self, report: Mapping[str, Any]) -> None:
        block = report.get("ai_insights")
        if isinstance(block, Mapping) and block:
            self.model["ai"] = redact_obj(dict(block))
            return
        analysis = _mapping(report.get("gemini_analysis"))
        if analysis.get("analysis"):
            self.model["ai"] = {
                "explain": {
                    "text": redact_text(analysis.get("analysis"), 4000),
                    "provider": redact_text(analysis.get("provider") or "", 60),
                    "model_used": redact_text(analysis.get("model_used") or "", 80),
                }
            }

    def add_report_entities(
        self, source_id: str, report: Mapping[str, Any], target: str, target_type: str
    ) -> None:
        try:
            from ..use_cases.pivot import extract_entities

            entities = extract_entities(report, target, target_type)
        except Exception:
            return
        for entity in entities:
            child_id = self.node(
                entity.value,
                entity.type,
                "entity",
                provenance=entity.source,
                confidence=entity.confidence,
            )
            self.edge(
                source_id,
                child_id,
                "pivot",
                strength=entity.strength,
                confidence=entity.confidence,
                label=entity.source,
                reason=entity.reason,
                provenance=f"estratto da {target}",
            )

    def finish(self) -> dict[str, Any]:
        if self.truncated_nodes or self.truncated_edges:
            self.model["graph_truncation"] = {
                "nodes_not_rendered": self.truncated_nodes,
                "edges_not_rendered": self.truncated_edges,
                "max_nodes": MAX_NODES,
                "max_edges": MAX_EDGES,
                "note": "il grafo HTML e' limitato per leggibilita'; "
                        "l'elenco completo resta in pivot_queue/JSON pivot",
            }
        self.model["timeline"].sort(key=lambda e: (e["date"] or "9999", e["label"]))
        counts: dict[str, int] = {}
        for finding in self.model["findings"]:
            counts[finding["target"]] = counts.get(finding["target"], 0) + 1
        for node in self.model["nodes"]:
            node["findings_count"] = counts.get(node["label"], 0)
        return self.model


def _report_target(report: Mapping[str, Any]) -> tuple[str, str]:
    target = str(
        report.get("target_normalized") or report.get("target")
        or report.get("target_raw") or "target"
    )
    target_type = str(report.get("target_type") or report.get("type") or "")
    if not target_type:
        try:
            from ..use_cases.pivot import classify_target_details

            target_type = str(classify_target_details(target).get("type") or "")
        except Exception:
            target_type = "sconosciuto"
    return target, target_type


def _verdict_block(report: Mapping[str, Any]) -> dict[str, Any] | None:
    verdict = _mapping(report.get("verdict"))
    if not verdict:
        return None
    return {
        "verdict": redact_text(verdict.get("verdict"), 60),
        "score": verdict.get("score"),
        "reasons": [redact_text(r, 400) for r in _values(verdict.get("reasons"))[:12]],
    }


def model_from_report(
    report: Mapping[str, Any],
    *,
    title: str = "",
    case_ref: str = "",
    analyst: str = "",
    with_entities: bool = True,
) -> dict[str, Any]:
    """Modello da una singola scansione salvata (offline, nessuna rete)."""

    target, target_type = _report_target(report)
    builder = _Builder(title or f"Rapporto {target}", "singola")
    builder.model["case_ref"] = redact_text(case_ref, 120)
    builder.model["analyst"] = redact_text(analyst, 120)
    builder.model["verdict"] = _verdict_block(report)
    node_id = builder.node(
        target,
        target_type,
        "target",
        verdict=_mapping(report.get("verdict")) or None,
        scanned=True,
        detail={
            "scanned_at": report.get("scanned_at"),
            "classification_reason": report.get("classification_reason"),
        },
    )
    if with_entities:
        builder.add_report_entities(node_id, report, target, target_type)
    builder.add_findings(target, report)
    builder.add_timeline(target, report)
    builder.add_evidence(target, report)
    builder.add_ai(report)
    return builder.finish()


def _add_correlations(
    builder: _Builder,
    correlations: Sequence[Mapping[str, Any]],
    target_ids: Mapping[str, str],
) -> None:
    for corr in correlations:
        if not isinstance(corr, Mapping):
            continue
        corr_type = redact_text(corr.get("type") or "identificatore", 120)
        value = redact_text(corr.get("value") or "", 300)
        strength = redact_text(corr.get("strength") or "", 30)
        ident_id = builder.node(
            value or corr_type,
            corr_type,
            "identifier",
            provenance="correlazione multi-target",
            confidence="alta" if strength == "strong" else "bassa",
            detail={"correlation_type": corr_type, "strength": strength, "review_status": corr.get("review_status", "provisional"), "identity_assertion": False},
        )
        for target in _values(corr.get("targets")):
            source_id = target_ids.get(str(target))
            if source_id:
                builder.edge(
                    source_id,
                    ident_id,
                    "correlation",
                    strength=strength,
                    label=corr_type,
                    reason=(
                        f"identificatore condiviso ({corr_type}): collegamento "
                        "da verificare, non prova di stesso proprietario"
                    ),
                    provenance="correlazione multi-target",
                )


def model_from_reports(
    reports: Mapping[str, Mapping[str, Any]],
    correlations: Sequence[Mapping[str, Any]] = (),
    *,
    title: str = "Rapporto di rete",
    case_ref: str = "",
    analyst: str = "",
) -> dict[str, Any]:
    """Modello da piu' report (rete multi-target) con correlazioni."""

    builder = _Builder(title, "rete")
    builder.model["case_ref"] = redact_text(case_ref, 120)
    builder.model["analyst"] = redact_text(analyst, 120)
    target_ids: dict[str, str] = {}
    for label, report in reports.items():
        target, target_type = _report_target(report)
        target = target or str(label)
        node_id = builder.node(
            target,
            target_type,
            "target",
            verdict=_mapping(report.get("verdict")) or None,
            scanned=True,
            detail={"scanned_at": report.get("scanned_at")},
        )
        target_ids[target] = node_id
        target_ids[str(label)] = node_id
        builder.add_report_entities(node_id, report, target, target_type)
        builder.add_findings(target, report)
        builder.add_timeline(target, report)
        builder.add_evidence(target, report)
        if builder.model["ai"] is None:
            builder.add_ai(report)
    if not correlations and len(reports) >= 2:
        try:
            from .correlation import find_correlations

            correlations = find_correlations(reports, min_shared=2)
        except Exception:
            correlations = []
    _add_correlations(builder, correlations, target_ids)
    return builder.finish()


def model_from_pivot(
    result: Mapping[str, Any],
    reports: Mapping[str, Mapping[str, Any]] | None = None,
    *,
    title: str = "",
    case_ref: str = "",
    analyst: str = "",
) -> dict[str, Any]:
    """Modello da un risultato pivot salvato (nodi/archi/entita'/rete)."""

    seeds = [str(s) for s in _values(result.get("seeds"))]
    builder = _Builder(
        title or ("Pivot " + ", ".join(seeds) if seeds else "Pivot"), "pivot"
    )
    builder.model["case_ref"] = redact_text(case_ref, 120)
    builder.model["analyst"] = redact_text(analyst, 120)
    network = _mapping(result.get("network_verdict"))
    if network:
        builder.model["verdict"] = {
            "verdict": redact_text(network.get("verdict"), 60),
            "score": network.get("score"),
            "reasons": [
                redact_text(r, 400) for r in _values(network.get("reasons"))[:12]
            ],
        }
    target_ids: dict[str, str] = {}
    for node in _values(result.get("nodes")):
        if not isinstance(node, Mapping):
            continue
        target = str(node.get("target") or "")
        if not target:
            continue
        node_id = builder.node(
            target,
            str(node.get("type") or "sconosciuto"),
            "target",
            verdict=_mapping(node.get("verdict")) or None,
            provenance=str(node.get("source") or ""),
            confidence=str(node.get("confidence") or ""),
            scanned=node.get("status") == "ok",
            detail={
                "status": node.get("status"),
                "depth": node.get("depth"),
                "from_target": node.get("from_target"),
                "reason": node.get("reason"),
                "report_json": node.get("report_json"),
            },
        )
        target_ids[target] = node_id
    builder.model["pivot_queue"] = {
        "stats": redact_obj(dict(_mapping(result.get("stats")))),
        "queue_stats": redact_obj(dict(_mapping(result.get("queue_stats")))),
        "entities_discovered": redact_obj(
            [dict(e) for e in _values(result.get("entities_discovered"))
             if isinstance(e, Mapping)]
        ),
        "skipped": redact_obj(
            [dict(e) for e in _values(result.get("skipped"))
             if isinstance(e, Mapping)]
        ),
        "discarded_entities": redact_obj(
            [dict(e) for e in _values(result.get("discarded_entities"))
             if isinstance(e, Mapping)]
        ),
    }
    # Schema principale (0.18.9): solo target scansionati pertinenti.
    # Entita' scoperte non scansionate, skipped e discarded restano
    # nelle liste pivot_queue separate, mai nodi del grafo principale.
    _pertinent = set(
        str(t) for t in _values(network.get("pertinent_targets")))
    if _pertinent:
        builder.model["nodes"] = [
            n for n in builder.model["nodes"]
            if n.get("label") in _pertinent
        ]
        target_ids = {
            t: i for t, i in target_ids.items() if t in _pertinent}
    for edge in _values(result.get("edges")):
        if not isinstance(edge, Mapping):
            continue
        source_label = str(edge.get("from") or "")
        target_label = str(edge.get("to") or "")
        if source_label not in target_ids or target_label not in target_ids:
            continue
        source_id = target_ids[source_label]
        target_id = target_ids[target_label]
        builder.edge(
            source_id,
            target_id,
            "pivot",
            strength=str(edge.get("strength") or ""),
            confidence=str(edge.get("confidence") or ""),
            label=str(edge.get("source") or ""),
            reason=str(edge.get("reason") or ""),
            provenance=f"estratto da {source_label}",
        )
    for label, report in (reports or {}).items():
        target, _ = _report_target(report)
        builder.add_findings(target or str(label), report)
        builder.add_timeline(target or str(label), report)
        builder.add_evidence(target or str(label), report)
        if builder.model["ai"] is None:
            builder.add_ai(report)
    _add_correlations(
        builder,
        [c for c in _values(result.get("correlations")) if isinstance(c, Mapping)],
        target_ids,
    )
    if isinstance(result.get("ai_insights"), Mapping):
        builder.model["ai"] = redact_obj(dict(result["ai_insights"]))
    return builder.finish()


def model_from_case(
    case: Mapping[str, Any],
    reports: Mapping[str, Mapping[str, Any]] | None = None,
    *,
    analyst: str = "",
) -> dict[str, Any]:
    """Modello da un caso locale: target, eventi, report collegati."""

    ref = str(case.get("ref") or "caso")
    builder = _Builder(f"Caso {ref}", "caso")
    builder.model["case_ref"] = redact_text(ref, 120)
    builder.model["analyst"] = redact_text(analyst, 120)
    if case.get("title") or case.get("notes"):
        builder.model["notes"].insert(
            0,
            redact_text(
                " ".join(
                    part
                    for part in (str(case.get("title") or ""), str(case.get("notes") or ""))
                    if part
                ),
                600,
            ),
        )
    case_id = builder.node(ref, "caso", "case", scanned=False)
    target_ids: dict[str, str] = {}
    reports = reports or {}
    for item in _values(case.get("targets")):
        if not isinstance(item, Mapping):
            continue
        target = str(item.get("target") or "")
        if not target:
            continue
        report = _mapping(reports.get(target))
        node_id = builder.node(
            target,
            str(item.get("target_type") or "sconosciuto"),
            "target",
            verdict=_mapping(report.get("verdict")) or None,
            scanned=bool(report),
            detail={"added_at": item.get("added_at")},
        )
        target_ids[target] = node_id
        builder.edge(case_id, node_id, "case", label="target del caso")
        if report:
            builder.add_findings(target, report)
            builder.add_timeline(target, report)
            builder.add_evidence(target, report)
            if builder.model["ai"] is None:
                builder.add_ai(report)
    for event in _values(case.get("events")):
        if not isinstance(event, Mapping):
            continue
        builder.model["timeline"].append(
            {
                "date": redact_text(event.get("created_at") or "", 60),
                "label": redact_text(
                    event.get("summary") or event.get("kind") or "Evento caso", 300
                ),
                "target": redact_text(event.get("target") or ref, 200),
                "source": redact_text(f"caso:{event.get('kind') or ''}", 120),
                "confidence": "certa",
            }
        )
        data = _mapping(event.get("data"))
        if data.get("evidence_manifest"):
            builder.model["evidence"].append(
                {
                    "target": redact_text(event.get("target") or ref, 200),
                    "bundle_dir": "",
                    "manifest": redact_text(data.get("evidence_manifest"), 400),
                    "manifest_sha256": redact_text(
                        data.get("evidence_manifest_sha256") or "", 80
                    ),
                    "screenshot": "",
                }
            )
    for event in _values(case.get("timeline")):
        if isinstance(event, Mapping) and len(builder.model["timeline"]) < MAX_TIMELINE:
            builder.model["timeline"].append(
                {
                    "date": redact_text(event.get("date") or "", 60),
                    "label": redact_text(event.get("label") or "Evento", 300),
                    "target": redact_text(event.get("target") or ref, 200),
                    "source": redact_text(event.get("source") or "", 240),
                    "sources": [redact_text(v, 160) for v in _values(event.get("sources"))],
                    "display_date": redact_text(event.get("display_date") or "", 60),
                    "precision": redact_text(event.get("precision") or "", 30),
                    "future": bool(event.get("future")),
                    # extract_timeline usa date_confidence: non perderla.
                    "date_confidence": redact_text(
                        event.get("date_confidence") or event.get("confidence") or "", 60
                    ),
                    "confidence": redact_text(
                        event.get("date_confidence") or event.get("confidence") or "", 60
                    ),
                }
            )
    if len(reports) >= 2:
        try:
            from .correlation import find_correlations

            _add_correlations(
                builder, find_correlations(reports, min_shared=2), target_ids
            )
        except Exception:
            pass
    return builder.finish()


def model_from_demo() -> dict[str, Any]:
    """Modello dal caso campione --demo (dati fittizi, nessuna persona reale)."""

    from ..demo import DEMO_CASE, demo_verdict

    label, score = demo_verdict()
    builder = _Builder("Demo osintr — caso campione fittizio", "demo")
    builder.model["verdict"] = {
        "verdict": label,
        "score": score,
        "reasons": [
            "servizi crypto ai clienti senza autorizzazione CASP, sito "
            "nascosto ai motori di ricerca e oggetto sociale in "
            "contraddizione con l'area clienti (dati fittizi di esempio)"
        ],
    }
    domain_id = builder.node(
        "cripto-esempio.com",
        "domain",
        "target",
        verdict=builder.model["verdict"],
        scanned=True,
        detail={"nota": "dominio fittizio di esempio"},
    )
    company_id = builder.node(
        "CRIPTO ESEMPIO, UNIPESSOAL LDA",
        "company",
        "entity",
        provenance="footer del sito (dati fittizi)",
        confidence="media",
    )
    builder.edge(
        domain_id, company_id, "pivot", strength="forte", confidence="media",
        label="societa dichiarata",
        reason="societa' dichiarata nel footer, stesso nome nel registro PT",
        provenance="caso campione demo",
    )
    for variant in ("cripto-esempio.net", "cripto-esempio.online"):
        variant_id = builder.node(
            variant, "domain", "entity",
            provenance="varianti typosquat registrate (dati fittizi)",
            confidence="media",
        )
        builder.edge(
            domain_id, variant_id, "correlation", strength="debole",
            label="typosquat",
            reason="variante typosquat registrata: collegamento da verificare",
            provenance="caso campione demo",
        )
    for code, points, description in DEMO_CASE["segnali"]:
        builder.model["findings"].append(
            {
                "target": "cripto-esempio.com",
                "code": code,
                "severity": "segnale",
                "points": points,
                "detail": description,
                "source": "demo",
            }
        )
    builder.model["notes"].append(
        "Attenuanti demo: " + "; ".join(DEMO_CASE["attenuanti"]) + "."
    )
    return builder.finish()


def detect_and_build(
    payload: Mapping[str, Any],
    *,
    title: str = "",
    case_ref: str = "",
    analyst: str = "",
) -> dict[str, Any]:
    """Riconosce pivot/caso/report singolo da un JSON salvato e costruisce."""

    if payload.get("mode") == "pivot" or (
        isinstance(payload.get("nodes"), list)
        and isinstance(payload.get("network_verdict"), Mapping)
    ):
        return model_from_pivot(payload, title=title, case_ref=case_ref, analyst=analyst)
    if isinstance(payload.get("targets"), list) and isinstance(
        payload.get("events"), list
    ) and payload.get("ref"):
        return model_from_case(payload, analyst=analyst)
    if isinstance(payload.get("correlations"), list) and isinstance(
        payload.get("targets"), list
    ):
        builder = _Builder(title or "Correlazioni archivio", "rete")
        builder.model["case_ref"] = redact_text(case_ref, 120)
        target_ids = {}
        for target in payload["targets"]:
            target_ids[str(target)] = builder.node(
                str(target), "sconosciuto", "target", scanned=True
            )
        _add_correlations(
            builder,
            [c for c in payload["correlations"] if isinstance(c, Mapping)],
            target_ids,
        )
        return builder.finish()
    return model_from_report(
        payload, title=title, case_ref=case_ref, analyst=analyst
    )


__all__ = [
    "detect_and_build",
    "model_from_case",
    "model_from_demo",
    "model_from_pivot",
    "model_from_report",
    "model_from_reports",
    "redact_obj",
    "redact_text",
]
