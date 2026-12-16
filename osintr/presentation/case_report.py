"""Report caso completo HTML+PDF offline (v0.17, parte B).

Un solo modello dati normalizzato (:func:`build_case_report_data`)
alimenta HTML autosufficiente e PDF, partendo solo da dati gia'
raccolti: caso locale (``CaseStore.show_case``), report di scansione
salvati, correlazioni e/o modello grafo esistente. Nessuna rete,
nessuna nuova raccolta, nessun file riaperto: gli hash sono quelli
dichiarati nei report piu' l'impronta SHA-256 del JSON canonico di
ogni report sorgente.

Sezioni: copertina, target e verdetti, correlazioni, analitica del
grafo (centralita'/componenti/cluster/nodi ponte), timeline, finding,
fonti/errori/copertura, evidenze e hash, avvisi watch (se forniti),
limiti e metodo.

Sicurezza: ogni stringa proveniente dai dati passa dalla redazione
segreti del modello grafo e da ``html.escape`` (HTML) / escaping XML
(PDF); nessun link esterno viene generato dai dati del target e
l'HTML non contiene script ne' risorse esterne (si apre offline).
reportlab e' opzionale e importato solo per il PDF: se assente,
:class:`CaseReportError` in italiano indica il rimedio e l'alternativa
HTML. Questo modulo non ricalcola verdetti ne' inventa collegamenti:
se manca un verdetto di rete, lo dichiara invece di sintetizzarlo.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from xml.sax.saxutils import escape as _xml_escape  # nosec B406 - solo escaping

from ..analysis.executive import build_executive_summary, calibrate_evidence_confidence
from .i18n import normalize_lang, t, verdict_label
from ..analysis.graph_analytics import analyze_graph
from ..analysis.graph_model import (
    model_from_case,
    model_from_report,
    model_from_reports,
    redact_obj,
    redact_text,
)

__all__ = [
    "CASE_REPORT_LIMITS",
    "CaseReportError",
    "build_case_report_data",
    "generate_case_report",
    "render_case_report_html",
    "render_case_report_pdf",
    "write_case_report",
    "write_case_report_html",
]

CASE_REPORT_LIMITS: tuple[str, ...] = (
    "Report generato offline dai dati gia' raccolti: nessuna nuova "
    "verifica live; i dati valgono alla data delle scansioni indicate.",
    "Verdetti e punteggi sono quelli gia' calcolati dalle regole "
    "osintr: questo report non li ricalcola e non sintetizza un "
    "verdetto di rete se non e' presente nei dati.",
    "Correlazioni, centralita', cluster e percorsi descrivono "
    "identificatori condivisi/provenienza: non provano stesso "
    "proprietario, controllo comune ne' illecito. Le persone restano "
    "soggette a omonimia.",
    "Un errore o una fonte saltata riducono la copertura: l'assenza di "
    "un finding non e' prova di assenza del fenomeno.",
    "Gli hash provano l'integrita' dei file dal momento della "
    "raccolta, non l'autenticita' della fonte ne' l'identita' "
    "dell'operatore. Conservare gli originali separatamente.",
    "Segreti (chiavi API, token, password) sono mascherati in ogni "
    "sezione; gli hash SHA-256 restano perche' sono riferimenti "
    "verificabili, non segreti.",
)

_MAX_FINDINGS = 300
_MAX_TIMELINE = 300
_MAX_SOURCES = 400
_MAX_CORRELATIONS = 200
_VERDICT_RANK = {"ALTO RISCHIO": 0, "SOSPETTO": 1, "DA VERIFICARE": 2, "PULITO": 3}
_VERDICT_COLORS = {
    "PULITO": "#15803d",
    "DA VERIFICARE": "#a16207",
    "SOSPETTO": "#c2410c",
    "ALTO RISCHIO": "#b91c1c",
}


class CaseReportError(RuntimeError):
    """Report caso non generabile (es. reportlab assente per il PDF)."""


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _text(value: Any, limit: int = 600) -> str:
    if value in (None, "", [], {}):
        return ""
    return redact_text(value, limit)


def _report_sha256(report: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        dict(report), ensure_ascii=False, sort_keys=True, default=str
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _normalise_reports(
    reports: Mapping[str, Mapping[str, Any]] | Sequence[Mapping[str, Any]] | None,
    report: Mapping[str, Any] | None,
) -> dict[str, Mapping[str, Any]]:
    normalised: dict[str, Mapping[str, Any]] = {}
    if report:
        label = _text(
            report.get("target_normalized") or report.get("target"), 200
        ) or "target"
        normalised[label] = report
    if isinstance(reports, Mapping):
        # Un singolo report passato come ``reports``: chiavi target/verdict
        # e valori non tutti dict di report.
        if reports.get("target") or reports.get("target_normalized"):
            label = _text(
                reports.get("target_normalized") or reports.get("target"), 200
            ) or "target"
            normalised.setdefault(label, reports)  # type: ignore[arg-type]
        else:
            for label, item in reports.items():
                if isinstance(item, Mapping):
                    normalised[str(label)] = item
    elif reports:
        for item in reports:
            if isinstance(item, Mapping):
                label = _text(
                    item.get("target_normalized") or item.get("target"), 200
                ) or f"target-{len(normalised) + 1}"
                normalised[label] = item
    return normalised


def _build_model(
    case: Mapping[str, Any] | None,
    reports: dict[str, Mapping[str, Any]],
    correlations: Sequence[Mapping[str, Any]] | None,
    model: Mapping[str, Any] | None,
    *,
    title: str,
    case_ref: str,
    analyst: str,
) -> dict[str, Any]:
    if model:
        return dict(model)
    if case:
        built = model_from_case(case, reports, analyst=analyst)
        if title:
            built["title"] = _text(title, 200)
        return built
    if len(reports) >= 2:
        return model_from_reports(
            reports,
            list(correlations or []),
            title=title or "Rapporto di caso",
            case_ref=case_ref,
            analyst=analyst,
        )
    if len(reports) == 1:
        only = next(iter(reports.values()))
        return model_from_report(
            only, title=title, case_ref=case_ref, analyst=analyst
        )
    return {
        "title": _text(title, 200) or "Rapporto di caso",
        "kind": "caso",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_ref": _text(case_ref, 120),
        "analyst": _text(analyst, 120),
        "verdict": None,
        "nodes": [],
        "edges": [],
        "findings": [],
        "timeline": [],
        "ai": None,
        "evidence": [],
        "notes": [],
    }


def _correlations_from_model(model: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Correlazioni ricavate dai nodi identificatore del modello grafo."""

    nodes = {
        str(node.get("id")): node
        for node in _values(model.get("nodes"))
        if isinstance(node, Mapping)
    }
    grouped: dict[str, dict[str, Any]] = {}
    for edge in _values(model.get("edges")):
        if not isinstance(edge, Mapping) or edge.get("kind") != "correlation":
            continue
        source = nodes.get(str(edge.get("source")), {})
        ident = nodes.get(str(edge.get("target")), {})
        if ident.get("kind") != "identifier":
            source, ident = ident, source
        key = str(ident.get("id") or edge.get("target"))
        entry = grouped.setdefault(
            key,
            {
                "type": _text(edge.get("label") or ident.get("type"), 120),
                "value": _text(ident.get("label"), 300),
                "strength": _text(edge.get("strength"), 30),
                "targets": [],
                "provenance": {},
                "reason": _text(edge.get("reason"), 400),
            },
        )
        label = _text(source.get("label"), 200)
        if label and label not in entry["targets"]:
            entry["targets"].append(label)
            entry["provenance"][label] = [
                _text(edge.get("provenance"), 300) or "correlazione multi-target"
            ]
    return sorted(
        grouped.values(),
        key=lambda item: (item["strength"] not in {"strong", "forte"}, -len(item["targets"])),
    )


def _normalise_correlations(
    correlations: Sequence[Mapping[str, Any]] | None,
    model: Mapping[str, Any],
) -> list[dict[str, Any]]:
    if not correlations:
        return _correlations_from_model(model)[:_MAX_CORRELATIONS]
    normalised: list[dict[str, Any]] = []
    for corr in correlations:
        if not isinstance(corr, Mapping):
            continue
        provenance = corr.get("provenance")
        normalised.append(
            {
                "type": _text(corr.get("type"), 120) or "identificatore",
                "value": _text(corr.get("value"), 300),
                "strength": _text(corr.get("strength"), 30),
                "targets": [_text(t, 200) for t in _values(corr.get("targets"))],
                "provenance": redact_obj(dict(provenance))
                if isinstance(provenance, Mapping)
                else {},
                "sources": [_text(s, 200) for s in _values(corr.get("sources"))],
                "reason": _text(corr.get("reason"), 400),
                "entity_status": _text(corr.get("entity_status"), 80),
                "entity_note": _text(corr.get("entity_note"), 400),
                "identity_assertion": False,
                "evidence_confidence": corr.get("evidence_confidence")
                if isinstance(corr.get("evidence_confidence"), Mapping)
                else calibrate_evidence_confidence(corr),
                "review": redact_obj(dict(corr["review"]))
                if isinstance(corr.get("review"), Mapping) else None,
            }
        )
    return normalised[:_MAX_CORRELATIONS]


def _inject_correlations(
    model: dict[str, Any],
    correlations: Sequence[Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """Aggiunge al modello le correlazioni esplicite non gia' presenti.

    Senza questo, un caso con correlazioni fornite dalla CLI ma report
    senza impronte condivise mostrerebbe la tabella correlazioni con
    un grafo analitico privo di quegli archi: sezioni incoerenti.
    """

    if not correlations:
        return model
    import re as _re

    nodes = [n for n in _values(model.get("nodes")) if isinstance(n, Mapping)]
    edges = [e for e in _values(model.get("edges")) if isinstance(e, Mapping)]
    by_label = {str(n.get("label")): str(n.get("id")) for n in nodes}
    existing = {
        (str(e.get("source")), str(e.get("target")), str(e.get("kind")))
        for e in edges
    }
    new_nodes = list(nodes)
    new_edges = list(edges)
    for corr in correlations:
        if not isinstance(corr, Mapping):
            continue
        corr_type = _text(corr.get("type"), 120) or "identificatore"
        value = _text(corr.get("value"), 300) or corr_type
        slug = _re.sub(
            r"[^a-z0-9]+", "-", f"identifier-{corr_type}-{value}".lower()
        ).strip("-")[:120]
        ident_id = slug or "identifier"
        if ident_id not in {str(n.get("id")) for n in new_nodes}:
            new_nodes.append(
                {
                    "id": ident_id,
                    "label": value,
                    "type": corr_type,
                    "kind": "identifier",
                    "scanned": False,
                    "verdict": None,
                    "score": None,
                    "reasons": [],
                    "provenance": "correlazione multi-target",
                    "confidence": "alta"
                    if _text(corr.get("strength"), 30) in {"strong", "forte"}
                    else "bassa",
                    "detail": {},
                }
            )
        provenance = corr.get("provenance")
        for target in _values(corr.get("targets")):
            source_id = by_label.get(str(target))
            if not source_id or (source_id, ident_id, "correlation") in existing:
                continue
            source_text = ""
            if isinstance(provenance, Mapping):
                source_text = ", ".join(
                    str(item) for item in _values(provenance.get(str(target)))
                )
            new_edges.append(
                {
                    "source": source_id,
                    "target": ident_id,
                    "kind": "correlation",
                    "strength": _text(corr.get("strength"), 30),
                    "confidence": "",
                    "label": corr_type,
                    "reason": _text(corr.get("reason"), 400)
                    or "identificatore condiviso: collegamento da verificare, "
                    "non prova di stesso proprietario",
                    "provenance": source_text or "correlazione multi-target",
                }
            )
            existing.add((source_id, ident_id, "correlation"))
    model = dict(model)
    model["nodes"] = new_nodes
    model["edges"] = new_edges
    return model


def _targets_section(
    case: Mapping[str, Any] | None,
    reports: dict[str, Mapping[str, Any]],
    model: Mapping[str, Any],
) -> list[dict[str, Any]]:
    findings_count = Counter(
        str(f.get("target"))
        for f in _values(model.get("findings"))
        if isinstance(f, Mapping)
    )
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    case_targets = {
        _text(item.get("target"), 200): item
        for item in _values((case or {}).get("targets"))
        if isinstance(item, Mapping)
    }
    for label, report in reports.items():
        target = _text(
            report.get("target_normalized") or report.get("target") or label, 200
        )
        verdict = _mapping(report.get("verdict"))
        rows.append(
            {
                "target": target,
                "type": _text(
                    report.get("target_type")
                    or report.get("type")
                    or _mapping(case_targets.get(target)).get("target_type"),
                    60,
                )
                or "sconosciuto",
                "verdict": _text(verdict.get("verdict"), 60) or None,
                "score": verdict.get("score")
                if isinstance(verdict.get("score"), (int, float))
                else None,
                "reasons": [_text(r, 400) for r in _values(verdict.get("reasons"))[:12]],
                "scanned_at": _text(report.get("scanned_at"), 60),
                "findings_count": findings_count.get(target, 0),
                "report_sha256": _report_sha256(report),
                "scanned": True,
            }
        )
        seen.add(target)
    for target, item in case_targets.items():
        if target and target not in seen:
            rows.append(
                {
                    "target": target,
                    "type": _text(item.get("target_type"), 60) or "sconosciuto",
                    "verdict": None,
                    "score": None,
                    "reasons": [],
                    "scanned_at": "",
                    "findings_count": findings_count.get(target, 0),
                    "report_sha256": "",
                    "scanned": False,
                }
            )
            seen.add(target)
    if not rows:
        for node in _values(model.get("nodes")):
            if isinstance(node, Mapping) and node.get("kind") == "target":
                rows.append(
                    {
                        "target": _text(node.get("label"), 200),
                        "type": _text(node.get("type"), 60) or "sconosciuto",
                        "verdict": _text(node.get("verdict"), 60) or None,
                        "score": node.get("score")
                        if isinstance(node.get("score"), (int, float))
                        else None,
                        "reasons": [_text(r, 400) for r in _values(node.get("reasons"))],
                        "scanned_at": "",
                        "findings_count": findings_count.get(
                            str(node.get("label")), 0
                        ),
                        "report_sha256": "",
                        "scanned": bool(node.get("scanned")),
                    }
                )
    rows.sort(
        key=lambda row: (
            _VERDICT_RANK.get(str(row["verdict"]), 9),
            -(row["score"] or 0),
            row["target"].lower(),
        )
    )
    return rows


def _sources_section(
    reports: dict[str, Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    sources: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    for label, report in reports.items():
        target = _text(
            report.get("target_normalized") or report.get("target") or label, 200
        )
        statuses = _mapping(report.get("source_status"))
        for source in sorted(statuses, key=lambda s: str(s).lower()):
            detail = statuses[source]
            if isinstance(detail, Mapping):
                status = _text(detail.get("status") or detail.get("stato"), 60)
                reason = _text(
                    detail.get("reason")
                    or detail.get("motivo")
                    or detail.get("message")
                    or detail.get("detail"),
                    400,
                )
            else:
                status, reason = _text(detail, 60), ""
            sources.append(
                {
                    "target": target,
                    "source": _text(source, 120),
                    "status": status or "n/d",
                    "reason": reason,
                }
            )
        for source in _values(report.get("sources_used")):
            if not any(
                row["target"] == target and row["source"] == _text(source, 120)
                for row in sources
            ):
                sources.append(
                    {
                        "target": target,
                        "source": _text(source, 120),
                        "status": "usata",
                        "reason": "",
                    }
                )
        for error in _values(report.get("errors")):
            if isinstance(error, Mapping):
                errors.append(
                    {
                        "target": target,
                        "source": _text(
                            error.get("source") or error.get("fonte"), 120
                        )
                        or "n/d",
                        "message": _text(
                            error.get("message") or error.get("errore") or error,
                            600,
                        ),
                    }
                )
            else:
                errors.append(
                    {"target": target, "source": "n/d", "message": _text(error, 600)}
                )
        cov = _mapping(_mapping(report.get("verdict")).get("coverage")) or _mapping(
            report.get("coverage")
        )
        if cov:
            pct = cov.get("pct_ok")
            coverage.append(
                {
                    "target": target,
                    "total": cov.get("total"),
                    "ok": cov.get("ok"),
                    "error": cov.get("error"),
                    "skipped": cov.get("skipped"),
                    "pct_ok": pct if isinstance(pct, (int, float)) else None,
                    "scan_mode": _text(cov.get("scan_mode"), 60),
                    "decisive_missing": [
                        _text(item, 120)
                        for item in _values(cov.get("decisive_missing"))
                    ],
                    "coverage_insufficient": bool(cov.get("coverage_insufficient")),
                }
            )
    return sources[:_MAX_SOURCES], errors[:_MAX_SOURCES], coverage


def _evidence_section(
    reports: dict[str, Mapping[str, Any]], model: Mapping[str, Any]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(row: dict[str, Any]) -> None:
        key = (row["target"], row["manifest"], row["manifest_sha256"])
        if key not in seen:
            seen.add(key)
            rows.append(row)

    for item in _values(model.get("evidence")):
        if isinstance(item, Mapping):
            add(
                {
                    "target": _text(item.get("target"), 200),
                    "bundle_dir": _text(item.get("bundle_dir"), 400),
                    "manifest": _text(item.get("manifest"), 400),
                    "manifest_sha256": _text(item.get("manifest_sha256"), 80),
                    "screenshot": _text(item.get("screenshot"), 200),
                    "files": [],
                }
            )
    for label, report in reports.items():
        target = _text(
            report.get("target_normalized") or report.get("target") or label, 200
        )
        bundle = _mapping(report.get("evidence_bundle"))
        if not bundle:
            continue
        files = []
        for entry in _values(bundle.get("files"))[:100]:
            if isinstance(entry, Mapping):
                files.append(
                    {
                        "name": _text(
                            entry.get("name") or entry.get("path") or entry.get("file"),
                            300,
                        ),
                        "sha256": _text(entry.get("sha256"), 80),
                        "size": entry.get("size")
                        if isinstance(entry.get("size"), (int, float))
                        else None,
                    }
                )
        add(
            {
                "target": target,
                "bundle_dir": _text(bundle.get("bundle_dir"), 400),
                "manifest": _text(bundle.get("manifest"), 400),
                "manifest_sha256": _text(bundle.get("manifest_sha256"), 80),
                "screenshot": _text(bundle.get("screenshot"), 200),
                "files": files,
            }
        )
        # Se la riga esisteva gia' dal modello senza file, arricchiscila.
        for row in rows:
            if row["target"] == target and files and not row["files"]:
                row["files"] = files
    return rows


def build_case_report_data(
    case: Mapping[str, Any] | None = None,
    reports: Mapping[str, Mapping[str, Any]]
    | Sequence[Mapping[str, Any]]
    | None = None,
    *,
    report: Mapping[str, Any] | None = None,
    correlations: Sequence[Mapping[str, Any]] | None = None,
    model: Mapping[str, Any] | None = None,
    title: str = "",
    case_ref: str = "",
    analyst: str = "",
    generated_at: str | None = None,
    watch_alerts: Sequence[Mapping[str, Any]] | None = None,
    extra_limits: Sequence[str] = (),
) -> dict[str, Any]:
    """Normalizza caso/report/correlazioni in sezioni pronte al rendering.

    Tutti gli input sono facoltativi ma almeno uno tra ``case``,
    ``reports``/``report`` e ``model`` deve contenere dati; in caso
    contrario solleva ``ValueError`` in italiano invece di produrre un
    report vuoto presentato come completo.
    """

    if case is not None and not isinstance(case, Mapping):
        raise ValueError("caso non valido: atteso un dict (show_case) o None")
    normalised_reports = _normalise_reports(reports, report)
    if not case and not normalised_reports and not model:
        raise ValueError(
            "nessun dato per il report caso: fornire caso, report di "
            "scansione o modello grafo gia' raccolti"
        )
    ref = _text(case_ref or (case or {}).get("ref") or (model or {}).get("case_ref"), 120)
    built_model = _build_model(
        case,
        normalised_reports,
        correlations,
        model,
        title=title,
        case_ref=ref,
        analyst=analyst,
    )
    built_model = _inject_correlations(built_model, correlations)
    # Redazione difensiva anche se il modello arriva dall'esterno.
    built_model = redact_obj(built_model)
    normalised_correlations = _normalise_correlations(correlations, built_model)
    targets = _targets_section(case, normalised_reports, built_model)
    verdict_counts = Counter(
        str(row["verdict"]) for row in targets if row["verdict"]
    )
    model_verdict = _mapping(built_model.get("verdict"))
    sources, errors, coverage = _sources_section(normalised_reports)
    findings = [
        {
            "target": _text(item.get("target"), 200),
            "code": _text(item.get("code"), 80),
            "severity": _text(item.get("severity"), 30),
            "points": item.get("points")
            if isinstance(item.get("points"), (int, float))
            else None,
            "detail": _text(item.get("detail"), 600),
            "source": _text(item.get("source"), 160),
            "confidence": _text(item.get("confidence"), 40),
            "evidence_confidence": calibrate_evidence_confidence(item),
        }
        for item in _values(built_model.get("findings"))
        if isinstance(item, Mapping)
    ]
    timeline = [
        {
            "date": _text(item.get("date"), 60),
            "label": _text(item.get("label"), 400),
            "target": _text(item.get("target"), 200),
            "source": _text(item.get("source"), 240),
            "display_date": _text(item.get("display_date"), 60),
            "precision": _text(item.get("precision"), 30),
            "future": bool(item.get("future")),
            "date_confidence": _text(item.get("date_confidence") or item.get("confidence"), 60),
            "confidence": _text(item.get("date_confidence") or item.get("confidence"), 60),
        }
        for item in _values(built_model.get("timeline"))
        if isinstance(item, Mapping)
    ]
    timeline.sort(key=lambda item: (item["date"] or "9999", item["label"]))
    try:
        analytics = analyze_graph(built_model, top_n=15, exclude_kinds=("case",))
    except ValueError as exc:
        analytics = {
            "node_count": len(_values(built_model.get("nodes"))),
            "edge_count": len(_values(built_model.get("edges"))),
            "centrality": [],
            "top_central": [],
            "components": [],
            "clusters": [],
            "articulation_points": [],
            "bridge_edges": [],
            "warnings": [str(exc)],
            "limits": [],
        }
    watch_summary = None
    if watch_alerts is not None:
        from ..analysis.watch_schedule import summarize_watch_changes

        watch_summary = summarize_watch_changes(list(watch_alerts))
    cover_title = (
        _text(title, 200)
        or _text(built_model.get("title"), 200)
        or (f"Rapporto di caso {ref}" if ref else "Rapporto di caso")
    )
    data = {
        "cover": {
            "title": cover_title,
            "case_ref": ref,
            "case_title": _text((case or {}).get("title"), 300),
            "case_notes": _text((case or {}).get("notes"), 1000),
            "analyst": _text(analyst or built_model.get("analyst"), 120),
            "generated_at": generated_at
            or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": _text(built_model.get("kind"), 60) or "caso",
            "target_count": len(targets),
            "scanned_count": sum(1 for row in targets if row["scanned"]),
            "finding_count": len(findings),
            "correlation_count": len(normalised_correlations),
            "offline": True,
        },
        "verdict_summary": {
            "counts": dict(sorted(verdict_counts.items())),
            "network_verdict": (
                {
                    "verdict": _text(model_verdict.get("verdict"), 60),
                    "score": model_verdict.get("score")
                    if isinstance(model_verdict.get("score"), (int, float))
                    else None,
                    "reasons": [
                        _text(r, 400) for r in _values(model_verdict.get("reasons"))
                    ],
                }
                if model_verdict.get("verdict")
                else None
            ),
            "note": (
                "Verdetto di rete presente nei dati sorgente."
                if model_verdict.get("verdict")
                else "Nessun verdetto di rete nei dati sorgente: sono "
                "riportati solo i verdetti per target, senza sintesi "
                "inventata."
            ),
        },
        "targets": targets,
        "correlations": normalised_correlations,
        "graph_analytics": analytics,
        "timeline": timeline[:_MAX_TIMELINE],
        "timeline_total": len(timeline),
        "findings": findings[:_MAX_FINDINGS],
        "findings_total": len(findings),
        "sources": sources,
        "errors": errors,
        "coverage": coverage,
        "evidence": _evidence_section(normalised_reports, built_model),
        "watch": watch_summary,
        "ai": built_model.get("ai"),
        "notes": [_text(note, 600) for note in _values(built_model.get("notes"))],
        "limits": list(CASE_REPORT_LIMITS)
        + [_text(limit, 600) for limit in extra_limits if _text(limit)],
        "model": {
            "node_count": len(_values(built_model.get("nodes"))),
            "edge_count": len(_values(built_model.get("edges"))),
        },
    }
    executive = build_executive_summary(data)
    data["executive"] = executive
    data["entity_resolution"] = executive["entity_resolution"]
    return data


def _ensure_data(
    data: Mapping[str, Any],
    kwargs: Mapping[str, Any],
) -> dict[str, Any]:
    if isinstance(data, Mapping) and "cover" in data and "targets" in data:
        return dict(data)
    if isinstance(data, Mapping) and (data.get("ref") or data.get("targets")):
        return build_case_report_data(case=data, **dict(kwargs))
    if isinstance(data, Mapping) and (
        data.get("target") or data.get("target_normalized")
    ):
        return build_case_report_data(report=data, **dict(kwargs))
    if isinstance(data, Mapping) and "nodes" in data:
        return build_case_report_data(model=data, **dict(kwargs))
    raise ValueError(
        "dati report caso non riconosciuti: usare build_case_report_data "
        "oppure passare caso/report/modello grafo"
    )


# --------------------------------------------------------------------- HTML

_CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#17202a;--muted:#5d6d7e;--line:#d5dbdb;--accent:#2456a6}
@media(prefers-color-scheme:dark){:root{--bg:#14181d;--card:#1e242c;--text:#e8edf2;--muted:#a7b3c0;--line:#39434f;--accent:#7fb0e8}}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
main{max-width:1080px;margin:0 auto;padding:16px}h1{font-size:1.6rem;margin:.2rem 0}h2{font-size:1.2rem;margin:1.6rem 0 .5rem}h3{font-size:1rem;margin:1rem 0 .4rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin:12px 0;overflow-x:auto}
.muted{color:var(--muted)}table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{border-bottom:1px solid var(--line);text-align:left;padding:6px 8px;vertical-align:top}
code{word-break:break-all}pre{white-space:pre-wrap;word-break:break-word}.verdict{font-weight:700}
nav a{margin-right:12px;color:var(--accent)}
.skip{position:absolute;left:-9999px;top:0;background:var(--card);color:var(--text);padding:10px 14px;z-index:10}
.skip:focus{left:8px;top:8px}:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
caption{text-align:left;font-weight:600;padding:6px 8px}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
@media print{body{background:#fff;color:#000}nav,.skip{display:none}.card{break-inside:avoid}}
"""


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]], empty: str, caption: str = "") -> str:
    head = "".join(f'<th scope="col">{_esc(header)}</th>' for header in headers)
    if rows:
        body = "".join(
            "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
            for row in rows
        )
    else:
        body = f'<tr><td colspan="{len(headers)}" class="muted">{_esc(empty)}</td></tr>'
    caption_text = caption or ("Tabella: " + ", ".join(str(h) for h in headers))
    return (
        f'<section class="card"><table><caption>{_esc(caption_text)}</caption>'
        f"<thead><tr>{head}</tr></thead>"
        f"<tbody>{body}</tbody></table></section>"
    )


def render_case_report_html(data: Mapping[str, Any], **kwargs: Any) -> str:
    """HTML completo autosufficiente, offline, senza script/link esterni."""

    lang = normalize_lang(kwargs.pop("lang", "it"))
    report = _ensure_data(data, kwargs)
    cover = _mapping(report.get("cover"))
    summary = _mapping(report.get("verdict_summary"))
    analytics = _mapping(report.get("graph_analytics"))
    network = _mapping(summary.get("network_verdict"))

    target_rows = []
    for row in _values(report.get("targets")):
        if not isinstance(row, Mapping):
            continue
        verdict = str(row.get("verdict") or t(lang, "not_scanned"))
        color = _VERDICT_COLORS.get(verdict, "#5d6d7e")
        reasons = "<br>".join(_esc(r) for r in _values(row.get("reasons")))
        target_rows.append(
            [
                _esc(row.get("target")),
                _esc(row.get("type")),
                f'<span class="verdict" style="color:{color}">{_esc(verdict_label(verdict, lang))}</span>'
                + (f" ({_esc(row.get('score'))})" if row.get("score") is not None else ""),
                reasons or '<span class="muted">—</span>',
                _esc(row.get("scanned_at") or "—"),
                _esc(row.get("findings_count", 0)),
            ]
        )
    correlation_rows = [
        [
            _esc(item.get("type")),
            f"<code>{_esc(item.get('value'))}</code>",
            _esc(item.get("strength") or "non dichiarata"),
            _esc(", ".join(str(t) for t in _values(item.get("targets")))),
            _esc(
                "; ".join(
                    f"{target}: {', '.join(str(s) for s in _values(sources))}"
                    for target, sources in _mapping(item.get("provenance")).items()
                )
                or ", ".join(str(s) for s in _values(item.get("sources")))
            ),
            _esc(
                f"{item.get('entity_status') or ''} · confidenza evidenza "
                f"{_mapping(item.get('evidence_confidence')).get('score', 'n/d')}/100 "
                f"({_mapping(item.get('evidence_confidence')).get('band', 'n/d')}) · "
                f"{item.get('entity_note') or item.get('reason') or ''}"
            ),
        ]
        for item in _values(report.get("correlations"))
        if isinstance(item, Mapping)
    ]
    centrality_rows = [
        [
            _esc(item.get("label")),
            _esc(item.get("type")),
            _esc(item.get("degree")),
            _esc(item.get("betweenness")),
            _esc(item.get("closeness")),
            _esc(verdict_label(item.get("verdict"), lang) or "—"),
        ]
        for item in _values(analytics.get("top_central"))
        if isinstance(item, Mapping)
    ]
    component_items = "".join(
        f"<li>{_esc(group.get('id'))}: {_esc(group.get('size'))} nodi; "
        f"target: {_esc(', '.join(str(t) for t in _values(group.get('targets'))) or 'nessuno')}; "
        f"membri: {_esc(', '.join(str(t) for t in _values(group.get('labels'))))}</li>"
        for group in _values(analytics.get("components"))
        if isinstance(group, Mapping)
    ) or '<li class="muted">Nessuna componente (grafo vuoto).</li>'
    cluster_items = "".join(
        f"<li>{_esc(group.get('id'))}: {_esc(group.get('size'))} nodi; "
        f"{_esc(', '.join(str(t) for t in _values(group.get('labels'))))}</li>"
        for group in _values(analytics.get("clusters"))
        if isinstance(group, Mapping)
    ) or '<li class="muted">Nessun cluster (grafo vuoto).</li>'
    articulation = ", ".join(
        str(item.get("label"))
        for item in _values(analytics.get("articulation_points"))
        if isinstance(item, Mapping)
    )
    timeline_rows = [
        [
            _esc((item.get("display_date") or item.get("date")) + (" (futura/scadenza)" if item.get("future") else "")),
            _esc(item.get("label")),
            _esc(item.get("target")),
            _esc(item.get("source")),
            _esc(f"{item.get('precision') or ''} · {item.get('date_confidence') or item.get('confidence') or ''}"),
        ]
        for item in _values(report.get("timeline"))
        if isinstance(item, Mapping)
    ]
    finding_rows = [
        [
            _esc(item.get("target")),
            f"<code>{_esc(item.get('code'))}</code>",
            _esc(item.get("severity")),
            _esc(item.get("points") if item.get("points") is not None else ""),
            _esc(item.get("detail")),
            _esc(
                f"{item.get('source') or ''} · confidenza evidenza "
                f"{_mapping(item.get('evidence_confidence')).get('score', 'n/d')}/100 "
                f"({_mapping(item.get('evidence_confidence')).get('band', 'n/d')})"
            ),
        ]
        for item in _values(report.get("findings"))
        if isinstance(item, Mapping)
    ]
    coverage_rows = [
        [
            _esc(item.get("target")),
            _esc(
                f"{item.get('ok', 'n/d')}/{item.get('total', 'n/d')}"
                + (
                    f" ({round(float(item['pct_ok']) * 100)}%)"
                    if isinstance(item.get("pct_ok"), (int, float))
                    else ""
                )
            ),
            _esc(item.get("error")),
            _esc(item.get("skipped")),
            _esc(item.get("scan_mode") or "n/d"),
            _esc(", ".join(str(x) for x in _values(item.get("decisive_missing"))) or "—"),
            _esc("sì" if item.get("coverage_insufficient") else "no"),
        ]
        for item in _values(report.get("coverage"))
        if isinstance(item, Mapping)
    ]
    source_rows = [
        [
            _esc(item.get("target")),
            _esc(item.get("source")),
            _esc(item.get("status")),
            _esc(item.get("reason")),
        ]
        for item in _values(report.get("sources"))
        if isinstance(item, Mapping)
    ]
    error_rows = [
        [_esc(item.get("target")), _esc(item.get("source")), _esc(item.get("message"))]
        for item in _values(report.get("errors"))
        if isinstance(item, Mapping)
    ]
    evidence_items = ""
    for item in _values(report.get("evidence")):
        if not isinstance(item, Mapping):
            continue
        files = "".join(
            f"<li><code>{_esc(entry.get('name'))}</code> SHA-256 "
            f"<code>{_esc(entry.get('sha256'))}</code></li>"
            for entry in _values(item.get("files"))
            if isinstance(entry, Mapping)
        )
        evidence_items += (
            f"<li>{_esc(item.get('target'))}: manifest "
            f"<code>{_esc(item.get('manifest') or 'n/d')}</code> SHA-256 "
            f"<code>{_esc(item.get('manifest_sha256') or 'n/d')}</code>"
            + (f" · bundle <code>{_esc(item.get('bundle_dir'))}</code>" if item.get("bundle_dir") else "")
            + (f"<ul>{files}</ul>" if files else "")
            + "</li>"
        )
    hash_rows = [
        [_esc(row.get("target")), f"<code>{_esc(row.get('report_sha256'))}</code>"]
        for row in _values(report.get("targets"))
        if isinstance(row, Mapping) and row.get("report_sha256")
    ]
    watch = _mapping(report.get("watch"))
    watch_block = ""
    if watch:
        watch_rows = [
            [
                _esc(item.get("severita")),
                _esc(item.get("target")),
                _esc(item.get("dettaglio")),
                _esc(item.get("creato_il")),
            ]
            for item in _values(watch.get("changes"))
            if isinstance(item, Mapping)
        ]
        watch_block = (
            '<h2 id="watch">Avvisi watch locali</h2>'
            f"<p>Avvisi {_esc(watch.get('alert_count', 0))} (non confermati "
            f"{_esc(watch.get('unacknowledged_count', 0))}), cambiamenti "
            f"{_esc(watch.get('change_count', 0))}. Nessun invio automatico.</p>"
            + _table(
                ["Severità", "Target", "Cambiamento", "Data"],
                watch_rows,
                "Nessun cambiamento watch registrato.",
            )
        )
    ai_block = ""
    if report.get("ai"):
        ai_text = json.dumps(report["ai"], indent=2, ensure_ascii=False, default=str)
        ai_block = (
            '<h2 id="ai">Sintesi AI (separata, consultiva)</h2>'
            '<section class="card"><p class="muted">L\'AI spiega/propone: '
            "punteggi e verdetti restano calcolati dalle regole.</p>"
            f"<pre>{_esc(ai_text)}</pre></section>"
        )
    counts_text = ", ".join(
        f"{verdict_label(name, lang)}: {count}"
        for name, count in _mapping(summary.get("counts")).items()
    ) or t(lang, "no_verdicts")
    network_text = (
        f"{t(lang, 'network_verdict')}: {_esc(verdict_label(network.get('verdict'), lang))}"
        + (f" ({_esc(network.get('score'))})" if network.get("score") is not None else "")
        if network
        else _esc(summary.get("note"))
    )
    limits_items = "".join(
        f"<li>{_esc(limit)}</li>" for limit in _values(report.get("limits"))
    )
    notes_items = "".join(
        f"<li>{_esc(note)}</li>" for note in _values(report.get("notes"))
    )
    executive = _mapping(report.get("executive")) or build_executive_summary(report)
    def _li(items):
        return "".join(f"<li>{_esc(item)}</li>" for item in items) or '<li class="muted">Nessuno dai dati raccolti.</li>'
    executive_block = f"""
<h2 id="esecutiva">{t(lang, "executive")}</h2>
<section class="card">
<p><strong>{_esc(executive.get('headline'))}</strong></p>
<h3>{t(lang, "decision_basis")}</h3><ul>{_li(_values(executive.get('decision_basis')))}</ul>
<h3>{t(lang, "key_evidence")}</h3><ul>{_li([
    f"{i.get('code')} · {i.get('target')} · confidenza evidenza {_mapping(i.get('confidence')).get('score')}/100 ({_mapping(i.get('confidence')).get('band')}) · {i.get('detail')}"
    for i in _values(executive.get('key_evidence')) if isinstance(i, Mapping)
])}</ul>
<h3>{t(lang, "key_links")}</h3><ul>{_li([
    f"{i.get('id')}: {', '.join(str(t) for t in _values(i.get('targets')))} — {i.get('reading')}"
    for i in _values(executive.get('key_links')) if isinstance(i, Mapping)
])}</ul>
<h3>{t(lang, "timeline_key")}</h3><ul>{_li([
    f"{i.get('display_date')} ({i.get('precision')}, {i.get('date_confidence')}): {i.get('label')} · {i.get('target')}"
    for i in _values(executive.get('timeline_key')) if isinstance(i, Mapping)
])}</ul>
<h3>{t(lang, "uncertainties")}</h3><ul>{_li(_values(executive.get('uncertainties')))}</ul>
<h3>{t(lang, "next_checks")}</h3><ul>{_li(_values(executive.get('next_checks')))}</ul>
<p class="muted">{_esc(' '.join(str(x) for x in _values(executive.get('limits'))))}</p>
</section>
<h2 id="entita">{t(lang, "entity_resolution")}</h2>
<section class="card"><ul>{_li([
    f"{e.get('id')}: {', '.join(str(t) for t in _values(e.get('targets')))} — {e.get('reading')} (identità non attribuita)"
    for e in _values(report.get('entity_resolution')) if isinstance(e, Mapping)
])}</ul></section>
"""
    meta_bits = [
        f"{t(lang, 'generated_offline')}: {_esc(cover.get('generated_at'))}",
        f"Target: {_esc(cover.get('target_count', 0))} "
        f"({t(lang, 'scanned')} {_esc(cover.get('scanned_count', 0))})",
        f"Finding: {_esc(cover.get('finding_count', 0))}",
        f"Correlazioni: {_esc(cover.get('correlation_count', 0))}",
    ]
    if cover.get("case_ref"):
        meta_bits.insert(0, f"{t(lang, 'case')}: {_esc(cover.get('case_ref'))}")
    if cover.get("analyst"):
        meta_bits.append(f"{t(lang, 'analyst')}: {_esc(cover.get('analyst'))}")
    return f"""<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(cover.get('title') or t(lang, 'case_report'))}</title>
<style>{_CSS}</style>
</head>
<body>
<a class="skip" href="#contenuto">{t(lang, "skip_content")}</a>
<main id="contenuto" tabindex="-1">
<h1>{_esc(cover.get('title') or t(lang, 'case_report'))}</h1>
<p class="muted">{' · '.join(meta_bits)} · {t(lang, "offline_note")}</p>
{f"<p>{_esc(cover.get('case_title'))}</p>" if cover.get('case_title') else ''}
{f"<p class='muted'>{_esc(cover.get('case_notes'))}</p>" if cover.get('case_notes') else ''}
<nav aria-label="{t(lang, 'sections')}">
<a href="#esecutiva">{t(lang, "nav_executive")}</a><a href="#target">{t(lang, "targets_verdicts")}</a><a href="#correlazioni">{t(lang, "nav_correlations")}</a><a href="#grafo">{t(lang, "nav_graph")}</a><a href="#timeline">Timeline</a><a href="#finding">{t(lang, "findings")}</a><a href="#fonti">{t(lang, "nav_sources")}</a><a href="#evidenze">{t(lang, "nav_evidence")}</a><a href="#limiti">{t(lang, "nav_limits")}</a>
</nav>
<section class="card"><strong>{network_text}</strong>
<p>{t(lang, "verdicts_by_target")}: {_esc(counts_text)}.</p><p class="muted">{t(lang, "data_language_note")}</p></section>
{executive_block}
<h2 id="target">{t(lang, "targets_verdicts")}</h2>
{_table(["Target", "Tipo", "Verdetto", "Ragioni", "Scansione", "Finding"], target_rows, "Nessun target nel caso/report.")}
<h2 id="correlazioni">{t(lang, "correlations")}</h2>
<p class="muted">Un identificatore condiviso è un collegamento da verificare, non prova di stesso proprietario.</p>
{_table(["Tipo", "Valore", "Forza", "Target", "Provenienza", "Motivo"], correlation_rows, "Nessuna correlazione tra target nei dati raccolti.")}
<h2 id="grafo">{t(lang, "graph_analytics")}</h2>
<section class="card"><p>Nodi {_esc(analytics.get('node_count', 0))}, archi {_esc(analytics.get('edge_count', 0))}, componenti {_esc(analytics.get('component_count', 0))}, cluster {_esc(analytics.get('cluster_count', 0))} (modularità {_esc(analytics.get('modularity', 0))}). Metodo: {_esc(analytics.get('method', ''))}</p>
<p class="muted">Centralità e cluster descrivono la struttura dei dati raccolti: non provano proprietà comune né illecito.</p>
{f"<p>Nodi ponte (rimuoverli separa il grafo): {_esc(articulation)}</p>" if articulation else ''}
</section>
<h3>Nodi più centrali</h3>
{_table(["Nodo", "Tipo", "Degree", "Betweenness", "Closeness", "Verdetto"], centrality_rows, "Grafo vuoto o senza nodi analizzabili.")}
<h3>Componenti connesse</h3>
<section class="card"><ul>{component_items}</ul></section>
<h3>Cluster</h3>
<section class="card"><ul>{cluster_items}</ul></section>
<h2 id="timeline">{t(lang, "timeline")}</h2>
{_table(["Data", "Evento", "Target", "Fonte", "Confidenza"], timeline_rows, "Nessun evento datato da evidenze.")}
<h2 id="finding">{t(lang, "findings")}</h2>
{_table(["Target", "Codice", "Severità", "Punti", "Dettaglio", "Fonte"], finding_rows, "Nessun finding nei dati raccolti.")}
<h2 id="fonti">{t(lang, "sources_coverage")}</h2>
<h3>Copertura per target</h3>
{_table(["Target", "Fonti ok", "Errori", "Saltate", "Modalità", "Fonti decisive mancanti", "Copertura insufficiente"], coverage_rows, "Copertura non dichiarata nei report sorgente.")}
<h3>Stato delle fonti</h3>
{_table(["Target", "Fonte", "Stato", "Motivo / dettaglio"], source_rows, "Stato delle fonti non registrato nei report sorgente.")}
<h3>Errori</h3>
{_table(["Target", "Fonte", "Errore"], error_rows, "Nessun errore di fonte registrato.")}
<h2 id="evidenze">{t(lang, "evidence_hash")}</h2>
<section class="card">{f'<ul>{evidence_items}</ul>' if evidence_items else '<p class="muted">Nessun bundle prove registrato nei dati sorgente.</p>'}</section>
<h3>Impronte SHA-256 dei report sorgente (JSON canonico)</h3>
{_table(["Target", "SHA-256 report"], hash_rows, "Nessun report sorgente con impronta calcolabile.")}
{watch_block}
{ai_block}
<h2 id="limiti">{t(lang, "limits_method")}</h2>
<section class="card"><ul>{limits_items}</ul>{f'<h3>Note dai dati sorgente</h3><ul>{notes_items}</ul>' if notes_items else ''}</section>
</main>
</body>
</html>
"""


def _atomic_write(path: Path, payload: bytes) -> dict[str, Any]:
    if path.is_dir():
        raise ValueError(f"percorso report non valido: {path} è una cartella")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {
        "path": str(path),
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def write_case_report_html(
    data: Mapping[str, Any], path: str | Path, **kwargs: Any
) -> dict[str, Any]:
    """Scrive l'HTML in modo atomico; restituisce path/bytes/sha256."""

    destination = Path(path).expanduser()
    payload = render_case_report_html(data, **kwargs).encode("utf-8")
    return _atomic_write(destination, payload)


# ---------------------------------------------------------------------- PDF

_WINANSI_EXTRA = set("—–‘’“”•…€")
_CHAR_MAP = {"→": "->", "←": "<-", "✓": "ok", "✔": "ok", "✗": "x", "✘": "x", "⚠": "!", "\u00a0": " "}


def _pdf_text(value: Any, limit: int | None = None) -> str:
    text = "" if value in (None, "", [], {}) else str(value)
    for source, replacement in _CHAR_MAP.items():
        text = text.replace(source, replacement)
    text = "".join(
        char if (ord(char) <= 255 or char in _WINANSI_EXTRA) else "?"
        for char in text
    )
    if limit is not None and len(text) > limit:
        text = text[:limit].rstrip() + " … [troncato nel PDF: valore completo nei dati sorgente]"
    return text


def render_case_report_pdf(
    data: Mapping[str, Any], path: str | Path, **kwargs: Any
) -> dict[str, Any]:
    """PDF caso completo da dati normalizzati (o caso/report/modello).

    Scrittura atomica; restituisce ``{path, bytes, sha256}``. Se
    reportlab manca solleva :class:`CaseReportError` in italiano con
    rimedio e alternativa HTML: nessun PDF parziale viene lasciato.
    """

    lang = normalize_lang(kwargs.pop("lang", "it"))
    report = _ensure_data(data, kwargs)
    destination = Path(path).expanduser()
    if destination.is_dir():
        raise ValueError(f"percorso PDF non valido: {destination} è una cartella")
    try:
        import reportlab  # noqa: F401
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfgen import canvas as pdf_canvas
        from reportlab.platypus import (
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise CaseReportError(
            "reportlab non è installato: impossibile generare il PDF del "
            "caso. Installalo con: pip install reportlab (oppure: pip "
            "install 'osintr[pdf]'). In alternativa genera il report "
            "HTML offline, che non richiede dipendenze."
        ) from exc

    cover = _mapping(report.get("cover"))
    summary = _mapping(report.get("verdict_summary"))
    analytics = _mapping(report.get("graph_analytics"))
    navy = colors.HexColor("#0f172a")
    blue = colors.HexColor("#2563eb")
    grey = colors.HexColor("#64748b")
    head_bg = colors.HexColor("#e2e8f0")
    line = colors.HexColor("#cbd5e1")
    width = 170 * mm
    base = dict(fontName="Helvetica", fontSize=9.2, leading=12.6, textColor=navy, alignment=TA_LEFT)
    styles = {
        "body": ParagraphStyle("body", **base),
        "small": ParagraphStyle("small", **{**base, "fontSize": 7.8, "leading": 10.2, "textColor": grey}),
        "cell": ParagraphStyle("cell", **{**base, "fontSize": 8.2, "leading": 10.6}),
        "cellb": ParagraphStyle("cellb", **{**base, "fontName": "Helvetica-Bold", "fontSize": 8.2, "leading": 10.6}),
        "mono": ParagraphStyle("mono", **{**base, "fontName": "Courier", "fontSize": 6.4, "leading": 7.8, "wordWrap": "CJK"}),
        "h1": ParagraphStyle("h1", **{**base, "fontName": "Helvetica-Bold", "fontSize": 14, "leading": 18, "spaceBefore": 14, "spaceAfter": 7, "keepWithNext": 1}),
        "h2": ParagraphStyle("h2", **{**base, "fontName": "Helvetica-Bold", "fontSize": 10.5, "leading": 14, "textColor": blue, "spaceBefore": 9, "spaceAfter": 4, "keepWithNext": 1}),
        "title": ParagraphStyle("title", **{**base, "fontName": "Helvetica-Bold", "fontSize": 20, "leading": 25}),
        "subtitle": ParagraphStyle("subtitle", **{**base, "fontSize": 11, "leading": 15, "textColor": grey}),
        "bullet": ParagraphStyle("bullet", **{**base, "leftIndent": 12, "bulletIndent": 2, "spaceAfter": 2}),
        "exec": ParagraphStyle("exec", **{**base, "fontSize": 8.2, "leading": 10.4, "leftIndent": 10, "bulletIndent": 2, "spaceAfter": 1.5}),
    }

    def para(value: Any, style: str = "body", *, limit: int | None = None) -> Any:
        return Paragraph(_xml_escape(_pdf_text(value, limit)), styles[style])

    def table(rows: list[list[Any]], widths: list[float]) -> Any:
        tbl = Table(rows, colWidths=widths, repeatRows=1)
        commands: list[tuple[Any, ...]] = [
            ("GRID", (0, 0), (-1, -1), 0.4, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("BACKGROUND", (0, 0), (-1, 0), head_bg),
        ]
        for index in range(1, len(rows)):
            if index % 2 == 0:
                commands.append(("BACKGROUND", (0, index), (-1, index), colors.HexColor("#f8fafc")))
        tbl.setStyle(TableStyle(commands))
        return tbl

    def header(labels: Sequence[str]) -> list[Any]:
        return [para(label, "cellb") for label in labels]

    story: list[Any] = []
    section = [0]

    def h1(title: str) -> None:
        section[0] += 1
        story.append(para(f"{section[0]}. {title}", "h1"))

    def h2(title: str) -> None:
        story.append(para(title, "h2"))

    def rows_or_empty(rows: list[list[Any]], headers: Sequence[str], empty: str) -> list[list[Any]]:
        return [header(headers)] + (rows or [[para(empty, "cell")] + [para("", "cell")] * (len(headers) - 1)])

    # Prima pagina: sintesi esecutiva limitata (una pagina logica).
    executive = _mapping(report.get("executive")) or build_executive_summary(report)
    story.append(para(t(lang, "executive_title"), "title"))
    story.append(Spacer(1, 3))
    story.append(para(executive.get("headline") or "Giudizio non disponibile", "subtitle"))
    scope = _mapping(executive.get("scope"))
    story.append(para(
        f"Caso {executive.get('case_ref') or 'n/d'} · target {scope.get('targets', 0)} "
        f"(scansionati {scope.get('scanned', 0)}) · finding {scope.get('findings', 0)} · "
        f"correlazioni {scope.get('correlations', 0)} · eventi timeline {scope.get('timeline_events', 0)}",
        "small",
    ))
    def _exec_section(title, items):
        story.append(para(title, "h2"))
        values = [str(item) for item in items if str(item).strip()]
        if not values:
            story.append(para(t(lang, "none_collected"), "small"))
        for value in values[:6]:
            story.append(para(f"- {value}", "exec", limit=230))
    _exec_section(t(lang, "decision_basis"), _values(executive.get("decision_basis"))[:4])
    _exec_section(t(lang, "key_evidence"), [
        f"{i.get('code')} · {i.get('target')} · confidenza evidenza "
        f"{_mapping(i.get('confidence')).get('score')}/100 "
        f"({_mapping(i.get('confidence')).get('band')}) · {i.get('detail')}"
        for i in _values(executive.get("key_evidence")) if isinstance(i, Mapping)
    ])
    _exec_section(t(lang, "key_links"), [
        f"{i.get('id')}: {', '.join(str(t) for t in _values(i.get('targets')))} — {i.get('reading')}"
        for i in _values(executive.get("key_links")) if isinstance(i, Mapping)
    ])
    _exec_section(t(lang, "timeline_key"), [
        f"{i.get('display_date')} ({i.get('precision')}, {i.get('date_confidence')}): "
        f"{i.get('label')} · {i.get('target')}"
        for i in _values(executive.get("timeline_key")) if isinstance(i, Mapping)
    ])
    _exec_section(t(lang, "uncertainties"), _values(executive.get("uncertainties"))[:5])
    _exec_section(t(lang, "next_checks"), _values(executive.get("next_checks"))[:5])
    story.append(para(" ".join(str(x) for x in _values(executive.get("limits"))), "small"))
    story.append(PageBreak())

    # Copertina dettagliata
    story.append(para(t(lang, "case_title_pdf"), "title"))
    story.append(Spacer(1, 3))
    story.append(para(cover.get("title") or "Rapporto di caso", "subtitle"))
    story.append(Spacer(1, 10))
    cover_rows = [header(["Voce", "Valore"])]
    for label, value in (
        ("Caso", cover.get("case_ref") or "n/d"),
        ("Titolo caso", cover.get("case_title") or "—"),
        ("Analista", cover.get("analyst") or "n/d"),
        ("Generato offline", cover.get("generated_at") or "n/d"),
        ("Target", f"{cover.get('target_count', 0)} (scansionati {cover.get('scanned_count', 0)})"),
        ("Finding", cover.get("finding_count", 0)),
        ("Correlazioni", cover.get("correlation_count", 0)),
        ("Grafo", f"{analytics.get('node_count', 0)} nodi, {analytics.get('edge_count', 0)} archi"),
    ):
        cover_rows.append([para(label, "cellb"), para(value, "cell")])
    story.append(table(cover_rows, [45 * mm, 125 * mm]))
    story.append(Spacer(1, 6))
    network = _mapping(summary.get("network_verdict"))
    if network:
        story.append(para(f"{t(lang, 'network_verdict')}: {verdict_label(network.get('verdict'), lang)}" + (f" ({network.get('score')})" if network.get("score") is not None else ""), "body"))
        for reason in _values(network.get("reasons")):
            story.append(para(f"- {reason}", "bullet"))
    else:
        story.append(para(summary.get("note") or "", "body"))
    counts = ", ".join(f"{verdict_label(k, lang)}: {v}" for k, v in _mapping(summary.get("counts")).items())
    story.append(para(f"{t(lang, 'verdicts_by_target')}: {counts or t(lang, 'no_verdicts')}. " + t(lang, "data_language_note"), "body"))
    if cover.get("case_notes"):
        story.append(Spacer(1, 4))
        story.append(para(cover.get("case_notes"), "small"))
    story.append(PageBreak())

    h1(t(lang, "targets_verdicts"))
    rows = []
    for row in _values(report.get("targets")):
        if isinstance(row, Mapping):
            rows.append([
                para(row.get("target"), "cell", limit=300),
                para(row.get("type"), "cell"),
                para((verdict_label(row.get("verdict"), lang) or t(lang, "not_scanned")) + (f" ({row.get('score')})" if row.get("score") is not None else ""), "cell"),
                para("; ".join(str(r) for r in _values(row.get("reasons"))) or "—", "cell", limit=900),
                para(row.get("scanned_at") or "—", "cell"),
            ])
    story.append(table(rows_or_empty(rows, ["Target", "Tipo", "Verdetto", "Ragioni", "Scansione"], "Nessun target nel caso/report."), [38 * mm, 22 * mm, 30 * mm, 55 * mm, 25 * mm]))

    h1(t(lang, "correlations"))
    story.append(para("Un identificatore condiviso è un collegamento da verificare, non prova di stesso proprietario."))
    story.append(Spacer(1, 3))
    rows = []
    for item in _values(report.get("correlations")):
        if isinstance(item, Mapping):
            provenance = "; ".join(
                f"{target}: {', '.join(str(s) for s in _values(sources))}"
                for target, sources in _mapping(item.get("provenance")).items()
            ) or ", ".join(str(s) for s in _values(item.get("sources")))
            rows.append([
                para(item.get("type"), "cell", limit=200),
                para(item.get("value"), "mono", limit=300),
                para(item.get("strength") or "non dichiarata", "cell"),
                para(", ".join(str(t) for t in _values(item.get("targets"))), "cell", limit=400),
                para(
                    f"{provenance or item.get('reason') or '—'} · {item.get('entity_status') or ''} · "
                    f"confidenza evidenza {_mapping(item.get('evidence_confidence')).get('score', 'n/d')}/100",
                    "cell", limit=700,
                ),
            ])
    story.append(table(rows_or_empty(rows, ["Tipo", "Valore", "Forza", "Target", "Provenienza / motivo"], "Nessuna correlazione tra target nei dati raccolti."), [32 * mm, 42 * mm, 20 * mm, 36 * mm, 40 * mm]))

    h1(t(lang, "entity_resolution"))
    story.append(para("Componenti collegate dai soli identificatori dichiarati: identita', proprieta' e controllo comune non sono attribuiti."))
    entities = [e for e in _values(report.get("entity_resolution")) if isinstance(e, Mapping)]
    if not entities:
        story.append(para("Nessuna componente collegata nei dati raccolti.", "small"))
    for entity in entities[:50]:
        story.append(para(
            f"- {entity.get('id')}: {', '.join(str(t) for t in _values(entity.get('targets')))} — "
            f"{entity.get('reading')} · stati: {entity.get('status_counts')}",
            "bullet", limit=900,
        ))

    h1(t(lang, "graph_analytics"))
    story.append(para(
        f"Nodi {analytics.get('node_count', 0)}, archi {analytics.get('edge_count', 0)}, "
        f"componenti {analytics.get('component_count', 0)}, cluster {analytics.get('cluster_count', 0)} "
        f"(modularità {analytics.get('modularity', 0)}). Centralità e cluster descrivono la "
        "struttura dei dati raccolti: non provano proprietà comune né illecito."
    ))
    h2("Nodi più centrali")
    rows = [
        [para(item.get("label"), "cell", limit=300), para(item.get("type"), "cell"),
         para(item.get("degree"), "cell"), para(item.get("betweenness"), "cell"),
         para(item.get("closeness"), "cell"), para(verdict_label(item.get("verdict"), lang) or "—", "cell")]
        for item in _values(analytics.get("top_central")) if isinstance(item, Mapping)
    ]
    story.append(table(rows_or_empty(rows, ["Nodo", "Tipo", "Degree", "Betweenness", "Closeness", "Verdetto"], "Grafo vuoto o senza nodi analizzabili."), [55 * mm, 30 * mm, 18 * mm, 25 * mm, 22 * mm, 20 * mm]))
    articulation = ", ".join(str(i.get("label")) for i in _values(analytics.get("articulation_points")) if isinstance(i, Mapping))
    if articulation:
        story.append(Spacer(1, 3))
        story.append(para(f"Nodi ponte (rimuoverli separa il grafo): {articulation}"))
    h2("Componenti e cluster")
    for title, key in (("Componenti connesse", "components"), ("Cluster", "clusters")):
        story.append(para(title, "cellb"))
        groups = [g for g in _values(analytics.get(key)) if isinstance(g, Mapping)]
        if not groups:
            story.append(para("Nessuna (grafo vuoto).", "small"))
        for group in groups:
            story.append(para(
                f"- {group.get('id')}: {group.get('size')} nodi; target: "
                f"{', '.join(str(t) for t in _values(group.get('targets'))) or 'nessuno'}; "
                f"membri: {', '.join(str(t) for t in _values(group.get('labels')))}",
                "bullet", limit=1200,
            ))

    h1(t(lang, "timeline"))
    rows = [
        [para(item.get("display_date") or item.get("date"), "cell"), para(item.get("label"), "cell", limit=600),
         para(item.get("target"), "cell", limit=200), para(item.get("source"), "cell", limit=300),
         para(f"{item.get('precision') or ''} · {item.get('date_confidence') or item.get('confidence') or ''}", "cell")]
        for item in _values(report.get("timeline")) if isinstance(item, Mapping)
    ]
    story.append(table(rows_or_empty(rows, ["Data", "Evento", "Target", "Fonte", "Confidenza"], "Nessun evento datato da evidenze."), [28 * mm, 72 * mm, 32 * mm, 22 * mm, 16 * mm]))

    h1(t(lang, "findings"))
    rows = [
        [para(item.get("target"), "cell", limit=200), para(item.get("code"), "mono"),
         para(item.get("severity"), "cell"),
         para(item.get("points") if item.get("points") is not None else "", "cell"),
         para(item.get("detail"), "cell", limit=700),
         para(f"{item.get('source') or ''} · conf. {_mapping(item.get('evidence_confidence')).get('score', 'n/d')}/100", "cell", limit=300)]
        for item in _values(report.get("findings")) if isinstance(item, Mapping)
    ]
    story.append(table(rows_or_empty(rows, ["Target", "Codice", "Severità", "Punti", "Dettaglio", "Fonte"], "Nessun finding nei dati raccolti."), [30 * mm, 34 * mm, 18 * mm, 13 * mm, 53 * mm, 22 * mm]))
    if int(report.get("findings_total") or 0) > len(rows):
        story.append(para(f"Mostrati {len(rows)} finding su {report.get('findings_total')}: elenco completo nei dati sorgente.", "small"))

    h1(t(lang, "sources_coverage"))
    h2("Copertura per target")
    rows = []
    for item in _values(report.get("coverage")):
        if isinstance(item, Mapping):
            pct = f" ({round(float(item['pct_ok']) * 100)}%)" if isinstance(item.get("pct_ok"), (int, float)) else ""
            rows.append([
                para(item.get("target"), "cell", limit=200),
                para(f"{item.get('ok', 'n/d')}/{item.get('total', 'n/d')}{pct}", "cell"),
                para(item.get("error"), "cell"), para(item.get("skipped"), "cell"),
                para(item.get("scan_mode") or "n/d", "cell"),
                para(", ".join(str(x) for x in _values(item.get("decisive_missing"))) or "—", "cell", limit=400),
            ])
    story.append(table(rows_or_empty(rows, ["Target", "Fonti ok", "Errori", "Saltate", "Modalità", "Fonti decisive mancanti"], "Copertura non dichiarata nei report sorgente."), [38 * mm, 26 * mm, 18 * mm, 18 * mm, 24 * mm, 46 * mm]))
    h2("Stato delle fonti")
    rows = [
        [para(item.get("target"), "cell", limit=200), para(item.get("source"), "cell"),
         para(item.get("status"), "cell"), para(item.get("reason"), "cell", limit=500)]
        for item in _values(report.get("sources")) if isinstance(item, Mapping)
    ]
    story.append(table(rows_or_empty(rows, ["Target", "Fonte", "Stato", "Motivo / dettaglio"], "Stato delle fonti non registrato nei report sorgente."), [38 * mm, 42 * mm, 24 * mm, 66 * mm]))
    h2("Errori")
    rows = [
        [para(item.get("target"), "cell", limit=200), para(item.get("source"), "cell"),
         para(item.get("message"), "cell", limit=700)]
        for item in _values(report.get("errors")) if isinstance(item, Mapping)
    ]
    story.append(table(rows_or_empty(rows, ["Target", "Fonte", "Errore"], "Nessun errore di fonte registrato."), [38 * mm, 42 * mm, 90 * mm]))

    h1(t(lang, "evidence_hash"))
    story.append(para("Gli hash provano l'integrità dei file dal momento della raccolta: non provano da soli l'autenticità della fonte né l'identità dell'operatore."))
    story.append(Spacer(1, 3))
    evidence = [i for i in _values(report.get("evidence")) if isinstance(i, Mapping)]
    if not evidence:
        story.append(para("Nessun bundle prove registrato nei dati sorgente."))
    for item in evidence:
        story.append(para(
            f"- {item.get('target')}: manifest {item.get('manifest') or 'n/d'}; "
            f"SHA-256 manifest {item.get('manifest_sha256') or 'n/d'}"
            + (f"; bundle {item.get('bundle_dir')}" if item.get("bundle_dir") else ""),
            "bullet", limit=900,
        ))
        for entry in _values(item.get("files")):
            if isinstance(entry, Mapping):
                story.append(para(f"  {entry.get('name')} SHA-256 {entry.get('sha256')}", "mono", limit=600))
    h2("Impronte SHA-256 dei report sorgente (JSON canonico)")
    rows = [
        [para(row.get("target"), "cell", limit=200), para(row.get("report_sha256"), "mono")]
        for row in _values(report.get("targets"))
        if isinstance(row, Mapping) and row.get("report_sha256")
    ]
    story.append(table(rows_or_empty(rows, ["Target", "SHA-256 report"], "Nessun report sorgente con impronta calcolabile."), [50 * mm, 120 * mm]))

    watch = _mapping(report.get("watch"))
    if watch:
        h1("Avvisi watch locali")
        story.append(para(f"Avvisi {watch.get('alert_count', 0)} (non confermati {watch.get('unacknowledged_count', 0)}), cambiamenti {watch.get('change_count', 0)}. Nessun invio automatico."))
        rows = [
            [para(item.get("severita"), "cell"), para(item.get("target"), "cell", limit=200),
             para(item.get("dettaglio"), "cell", limit=700), para(item.get("creato_il"), "cell")]
            for item in _values(watch.get("changes")) if isinstance(item, Mapping)
        ]
        story.append(table(rows_or_empty(rows, ["Severità", "Target", "Cambiamento", "Data"], "Nessun cambiamento watch registrato."), [22 * mm, 38 * mm, 82 * mm, 28 * mm]))

    if report.get("ai"):
        h1("Sintesi AI (separata, consultiva)")
        story.append(para("L'AI spiega/propone: punteggi e verdetti restano calcolati dalle regole.", "small"))
        ai_text = json.dumps(report["ai"], indent=2, ensure_ascii=False, default=str)
        story.append(para(ai_text, "mono", limit=6000))

    h1(t(lang, "limits_method"))
    for limit in _values(report.get("limits")):
        story.append(para(f"- {limit}", "bullet"))
    notes = _values(report.get("notes"))
    if notes:
        h2("Note dai dati sorgente")
        for note in notes:
            story.append(para(f"- {note}", "bullet"))

    case_label = _pdf_text(cover.get("case_ref") or cover.get("title") or "caso", 80)

    class _NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._saved: list[dict[str, Any]] = []

        def showPage(self) -> None:  # noqa: N802 - API reportlab
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total = len(self._saved)
            for state in self._saved:
                self.__dict__.update(state)
                self.setFont("Helvetica", 7.5)
                self.setFillColor(grey)
                self.drawString(20 * mm, 12 * mm, f"osintr — rapporto di caso {case_label} (offline)")
                self.drawRightString(190 * mm, 12 * mm, f"{t(lang, 'page')} {self._pageNumber} {t(lang, 'of')} {total}")
                super().showPage()
            super().save()

    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(destination.parent), prefix=destination.name + ".", suffix=".tmp"
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        doc = SimpleDocTemplate(
            str(tmp_path), pagesize=A4,
            leftMargin=20 * mm, rightMargin=20 * mm,
            topMargin=18 * mm, bottomMargin=18 * mm,
            title=_pdf_text(cover.get("title") or "Rapporto di caso osintr", 120),
            author=_pdf_text(cover.get("analyst") or "osintr", 80),
        )
        doc.build(story, canvasmaker=_NumberedCanvas)
        payload = tmp_path.read_bytes()
        if not payload.startswith(b"%PDF"):
            raise CaseReportError("generazione PDF fallita: output non valido")
        return _atomic_write(destination, payload)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def write_case_report(
    data: Mapping[str, Any],
    *,
    html_path: str | Path | None = None,
    pdf_path: str | Path | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Scrive HTML e/o PDF; il PDF e' tentato per primo.

    Cosi', se reportlab manca, l'errore arriva prima di lasciare un
    HTML che sembra un successo completo; l'HTML da solo resta
    disponibile chiamando :func:`write_case_report_html`.
    """

    if not html_path and not pdf_path:
        raise ValueError("indicare almeno html_path o pdf_path per il report caso")
    lang = normalize_lang(kwargs.pop("lang", "it"))
    normalised = _ensure_data(data, kwargs)
    result: dict[str, Any] = {}
    if pdf_path:
        result["pdf"] = render_case_report_pdf(normalised, pdf_path, lang=lang)
    if html_path:
        result["html"] = write_case_report_html(normalised, html_path, lang=lang)
    return result


def generate_case_report(
    case: Mapping[str, Any] | None = None,
    reports: Mapping[str, Mapping[str, Any]]
    | Sequence[Mapping[str, Any]]
    | None = None,
    *,
    html_path: str | Path | None = None,
    pdf_path: str | Path | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """One-call per CLI: costruisce i dati e scrive i file richiesti.

    Restituisce ``{data, html?, pdf?}`` con path/bytes/sha256 dei file.
    Senza percorsi restituisce solo i dati normalizzati.
    """

    lang = normalize_lang(kwargs.pop("lang", "it"))
    data = build_case_report_data(case, reports, **kwargs)
    result: dict[str, Any] = {"data": data}
    if html_path or pdf_path:
        result.update(write_case_report(data, html_path=html_path, pdf_path=pdf_path, lang=lang))
    return result
