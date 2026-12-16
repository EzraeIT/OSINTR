"""Export interoperabili dal modello grafo: STIX/MISP/CSV/JSON/JSONL/GraphML.

Tutto offline e stdlib. Gli UUID STIX sono deterministici (uuid5 da
namespace fisso + contenuto): riesportare lo stesso caso produce gli
stessi identificativi, cosi' un destinatario puo' deduplicare. Il
marking TLP e' dichiarato (default TLP:AMBER, dati di indagine da
condividere con cautela) e puo' essere cambiato dal chiamante. Provenienza e confidenza viaggiano in descrizioni e
proprieta' custom ``x_osintr_*``; la co-presenza nel grafo NON viene
mai esportata come stesso proprietario: le relazioni dicono
``related-to`` con la motivazione, non ``attributed-to``.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Mapping

from .graph_model import redact_obj, redact_text

_STIX_NS = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")
_TLP_IDS = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:AMBER+STRICT": "marking-definition--a5b5c1f4-1c5a-4c3f-9b6e-2f4d5a6b7c8d",
    "TLP:RED": "marking-definition--c78f5895-83c2-4611-8161-35a2d1b0f3e0",
}

# tipo nodo osintr -> (oggetto STIX, proprieta' valore) per observed-data SCO
_SCO = {
    "domain": ("domain-name", "value"),
    "email": ("email-addr", "value"),
    "ipv4": ("ipv4-addr", "value"),
    "ipv6": ("ipv6-addr", "value"),
    "url": ("url", "value"),
    "wallet": ("x-crypto-wallet", "value"),
    "wallet_evm": ("x-crypto-wallet", "value"),
    "wallet_tron": ("x-crypto-wallet", "value"),
    "wallet_btc": ("x-crypto-wallet", "value"),
    "phone": ("x-phone-number", "value"),
    "username": ("user-account", "account_login"),
    "file": ("file", "name"),
}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _safe_json(value: Any) -> Any:
    """Redazione ricorsiva + valori JSON validi (niente NaN/infiniti)."""

    value = redact_obj(value)
    if isinstance(value, Mapping):
        return {str(k): _safe_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return redact_text(value, 1000)


def _csv_cell(value: Any, limit: int = 500) -> str:
    """Cella CSV redatta e neutra per fogli di calcolo (formula injection)."""

    text = redact_text(value, limit)
    stripped = text.lstrip(" \t\r\n")
    if stripped[:1] in {"=", "+", "-", "@", "|", "%"}:
        return "'" + text
    return text


def _csv_number(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, float) and not math.isfinite(value):
        return ""
    return value if isinstance(value, (int, float)) else _csv_cell(value, 60)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stix_id(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(_STIX_NS, f'osintr:{kind}:{seed}')}"


def _confidence(value: Any) -> int | None:
    return {"alta": 90, "media": 60, "bassa": 30}.get(str(value or "").lower())


def export_stix(model: Mapping[str, Any], *, tlp: str = "TLP:AMBER") -> dict[str, Any]:
    """Bundle STIX 2.1: identity, observed-data, indicator, relationship, report."""

    tlp = tlp.upper() if tlp.upper() in _TLP_IDS else "TLP:AMBER"
    marking = _TLP_IDS[tlp]
    now = _now()
    objects: list[dict[str, Any]] = []
    identity_id = _stix_id("identity", "osintr")
    objects.append(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "osintr",
            "identity_class": "system",
            "description": "Strumento OSINT locale: verdetto a regole, "
            "provenienza dichiarata, nessun collegamento esportato come "
            "attribuzione.",
            "object_marking_refs": [marking],
        }
    )
    node_refs: dict[str, str] = {}
    for node in _values(model.get("nodes")):
        if not isinstance(node, Mapping):
            continue
        node_id = str(node.get("id") or "")
        label = _csv_cell(node.get("label"), 300)
        node_type = str(node.get("type") or "sconosciuto")
        sco_type, sco_prop = _SCO.get(node_type, (None, None))
        if node.get("kind") == "identifier":
            sco_type, sco_prop = None, None
        if sco_type:
            sco: dict[str, Any] = {
                "type": sco_type,
                "spec_version": "2.1",
                "id": _stix_id(sco_type, f"{node_type}:{label}"),
                sco_prop: label,
            }
            objects.append(sco)
            observed_id = _stix_id("observed-data", node_id)
            objects.append(
                {
                    "type": "observed-data",
                    "spec_version": "2.1",
                    "id": observed_id,
                    "created": now,
                    "modified": now,
                    "created_by_ref": identity_id,
                    "first_observed": now,
                    "last_observed": now,
                    "number_observed": 1,
                    "object_refs": [sco["id"]],
                    "object_marking_refs": [marking],
                    "x_osintr_type": node_type,
                    "x_osintr_kind": node.get("kind"),
                    "x_osintr_verdict": node.get("verdict"),
                    "x_osintr_score": node.get("score"),
                    "x_osintr_provenance": _csv_cell(node.get("provenance"), 300),
                    "x_osintr_confidence": _confidence(node.get("confidence")),
                }
            )
            node_refs[node_id] = observed_id
        else:
            # Persone/societa'/identificatori condivisi: identity STIX
            # con classe dichiarata, omonimia esplicita per le persone.
            identity_class = {
                "person": "individual",
                "company": "organization",
                "company_name": "organization",
                "case": "organization",
            }.get(node_type, "unknown")
            obj_id = _stix_id("identity", node_id)
            description = _csv_cell(node.get("provenance"), 300)
            if node_type == "person":
                description = (
                    description
                    + " Persona da registro/fonte pubblica: identita' non "
                    "attribuita, omonimia possibile."
                ).strip()
            objects.append(
                {
                    "type": "identity",
                    "spec_version": "2.1",
                    "id": obj_id,
                    "created": now,
                    "modified": now,
                    "created_by_ref": identity_id,
                    "name": label,
                    "identity_class": identity_class,
                    "description": description,
                    "object_marking_refs": [marking],
                    "x_osintr_type": node_type,
                    "x_osintr_kind": node.get("kind"),
                    "x_osintr_verdict": node.get("verdict"),
                    "x_osintr_score": node.get("score"),
                    "x_osintr_confidence": _confidence(node.get("confidence")),
                }
            )
            node_refs[node_id] = obj_id
    for edge in _values(model.get("edges")):
        if not isinstance(edge, Mapping):
            continue
        source_ref = node_refs.get(str(edge.get("source")))
        target_ref = node_refs.get(str(edge.get("target")))
        if not source_ref or not target_ref:
            continue
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id(
                    "relationship",
                    f"{edge.get('source')}->{edge.get('target')}:{edge.get('kind')}:{edge.get('label')}",
                ),
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "relationship_type": "related-to",
                "source_ref": source_ref,
                "target_ref": target_ref,
                "description": redact_text(
                    edge.get("reason")
                    or "collegamento da provenienza/correlazione, non "
                    "attribuzione ne' stesso proprietario",
                    500,
                ),
                "confidence": _confidence(edge.get("confidence")),
                "object_marking_refs": [marking],
                "x_osintr_edge_kind": edge.get("kind"),
                "x_osintr_strength": edge.get("strength"),
                "x_osintr_provenance": _csv_cell(edge.get("provenance"), 300),
            }
        )
    for finding in _values(model.get("findings")):
        if not isinstance(finding, Mapping):
            continue
        code = redact_text(finding.get("code"), 80)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _stix_id(
                    "indicator",
                    f"{finding.get('target')}:{code}:{finding.get('detail')}",
                ),
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": code,
                "description": redact_text(finding.get("detail"), 500),
                "indicator_types": ["anomalous-activity"],
                "pattern_type": "stix",
                "pattern": f"[x-osintr-finding:code = '{code}']",
                "valid_from": now,
                "object_marking_refs": [marking],
                "x_osintr_target": redact_text(finding.get("target"), 200),
                "x_osintr_severity": finding.get("severity"),
                "x_osintr_points": finding.get("points"),
                "x_osintr_source": finding.get("source"),
            }
        )
    verdict = _mapping(model.get("verdict"))
    report_id = _stix_id(
        "report", f"{model.get('title')}:{model.get('case_ref')}:{verdict.get('verdict')}"
    )
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": redact_text(model.get("title") or "Rapporto osintr", 300),
            "description": redact_text(
                "Verdetto a regole: "
                f"{verdict.get('verdict') or 'n/d'} "
                f"(punteggio {verdict.get('score') if verdict.get('score') is not None else 'n/d'}). "
                + " ".join(str(r) for r in _values(verdict.get("reasons"))[:5])
                + " Co-presenza nel grafo non dichiarata come stesso proprietario.",
                1000,
            ),
            "published": now,
            "report_types": ["threat-report"],
            "object_refs": [obj["id"] for obj in objects],
            "object_marking_refs": [marking],
            "x_osintr_case_ref": model.get("case_ref") or None,
            "x_osintr_kind": model.get("kind"),
            "x_osintr_tlp": tlp,
        }
    )
    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"{model.get('title')}:{model.get('case_ref')}"),
        "objects": objects,
    }


_MISP_TYPES = {
    "domain": ("domain", "Network activity"),
    "email": ("email-src", "Payload delivery"),
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "url": ("url", "Network activity"),
    "phone": ("phone-number", "Other"),
    "username": ("text", "Other"),
    "person": ("text", "Other"),
    "company": ("text", "Other"),
    "company_name": ("text", "Other"),
    "wallet": ("btc", "Financial fraud"),
    "wallet_btc": ("btc", "Financial fraud"),
    "wallet_evm": ("text", "Financial fraud"),
    "wallet_tron": ("text", "Financial fraud"),
    "cnpj": ("text", "Other"),
    "nif_pt": ("text", "Other"),
    "vat": ("text", "Other"),
    "iban": ("iban", "Financial fraud"),
}


def export_misp(model: Mapping[str, Any], *, tlp: str = "TLP:AMBER") -> dict[str, Any]:
    """Evento MISP JSON: attributi tipizzati, tag verdetto/TLP, commenti."""

    verdict = _mapping(model.get("verdict"))
    attributes: list[dict[str, Any]] = []
    for node in _values(model.get("nodes")):
        if not isinstance(node, Mapping) or node.get("kind") == "case":
            continue
        node_type = str(node.get("type") or "sconosciuto")
        misp_type, category = _MISP_TYPES.get(node_type, ("text", "Other"))
        comment_parts = [f"osintr tipo={node_type} kind={node.get('kind')}"]
        if node.get("verdict"):
            comment_parts.append(
                f"verdetto={node['verdict']} punteggio={node.get('score')}"
            )
        if node.get("provenance"):
            comment_parts.append(f"provenienza={redact_text(node['provenance'], 200)}")
        if node_type == "person":
            comment_parts.append("identita non attribuita, omonimia possibile")
        attributes.append(
            {
                "type": misp_type,
                "category": category,
                "value": redact_text(node.get("label"), 500),
                "to_ids": False,
                "comment": "; ".join(comment_parts),
                "Tag": [{"name": f"osintr:{node_type}"}],
            }
        )
    for evidence in _values(model.get("evidence")):
        if not isinstance(evidence, Mapping):
            continue
        digest = str(evidence.get("manifest_sha256") or "")
        if re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            attributes.append(
                {
                    "type": "sha256",
                    "category": "Artifacts dropped",
                    "value": digest.lower(),
                    "to_ids": False,
                    "comment": "hash manifest bundle prove osintr per "
                    + redact_text(evidence.get("target"), 200),
                }
            )
    tags = [{"name": tlp.lower()}, {"name": "osintr"}]
    if verdict.get("verdict"):
        tags.append(
            {"name": "osintr:verdetto-" + str(verdict["verdict"]).lower().replace(" ", "-")}
        )
    if model.get("case_ref"):
        tags.append({"name": f"osintr:caso-{model['case_ref']}"})
    return {
        "Event": {
            "info": redact_text(model.get("title") or "Rapporto osintr", 300),
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "published": False,
            "analysis": "1",
            "threat_level_id": "2" if verdict.get("verdict") in {"SOSPETTO", "ALTO RISCHIO"} else "3",
            "distribution": "0",
            "Attribute": attributes,
            "Tag": tags,
            "Object": [
                {
                    "name": "osintr-finding",
                    "meta-category": "misc",
                    "description": "Finding osintr con codice, severita e punti verdetto",
                    "Attribute": [
                        {
                            "type": "text",
                            "object_relation": "code",
                            "value": redact_text(f.get("code"), 80),
                            "comment": redact_text(
                                f"{f.get('target')} severita={f.get('severity')} "
                                f"punti={f.get('points')} fonte={f.get('source')}: "
                                f"{f.get('detail')}",
                                500,
                            ),
                        }
                        for f in _values(model.get("findings"))
                        if isinstance(f, Mapping)
                    ],
                }
            ]
            if model.get("findings")
            else [],
        }
    }


def export_csv(model: Mapping[str, Any], *, section: str = "entities") -> str:
    """CSV entita' (default), finding o correlazioni/archi."""

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    if section == "findings":
        writer.writerow(["target", "code", "severity", "points", "detail", "source"])
        for finding in _values(model.get("findings")):
            if isinstance(finding, Mapping):
                writer.writerow(
                    [
                        _csv_cell(finding.get(f), 500)
                        for f in ("target", "code", "severity", "points", "detail", "source")
                    ]
                )
    elif section in {"correlations", "edges"}:
        labels = {
            str(n.get("id")): str(n.get("label"))
            for n in _values(model.get("nodes"))
            if isinstance(n, Mapping)
        }
        writer.writerow(
            ["source", "target", "kind", "strength", "confidence", "label", "reason", "provenance"]
        )
        for edge in _values(model.get("edges")):
            if isinstance(edge, Mapping):
                writer.writerow(
                    [
                        _csv_cell(labels.get(str(edge.get("source")), edge.get("source")), 300),
                        _csv_cell(labels.get(str(edge.get("target")), edge.get("target")), 300),
                        _csv_cell(edge.get("kind"), 60),
                        _csv_cell(edge.get("strength"), 60),
                        _csv_cell(edge.get("confidence"), 60),
                        _csv_cell(edge.get("label"), 200),
                        _csv_cell(edge.get("reason"), 500),
                        _csv_cell(edge.get("provenance"), 300),
                    ]
                )
    else:
        writer.writerow(
            ["label", "type", "kind", "scanned", "verdict", "score",
             "findings_count", "confidence", "provenance"]
        )
        for node in _values(model.get("nodes")):
            if isinstance(node, Mapping):
                writer.writerow(
                    [
                        _csv_cell(node.get("label"), 300),
                        _csv_cell(node.get("type"), 80),
                        _csv_cell(node.get("kind"), 40),
                        "si" if node.get("scanned") else "no",
                        _csv_cell(node.get("verdict"), 60),
                        _csv_number(node.get("score")),
                        _csv_number(node.get("findings_count", 0)),
                        _csv_cell(node.get("confidence"), 40),
                        _csv_cell(node.get("provenance"), 300),
                    ]
                )
    return buffer.getvalue()


def export_json(model: Mapping[str, Any], *, tlp: str = "TLP:AMBER") -> dict[str, Any]:
    """Modello grafo JSON versionato, redatto ricorsivamente e deterministico."""

    payload = _safe_json(dict(model))
    if not isinstance(payload, dict):
        payload = {}
    return {
        "schema": "osintr.graph-model",
        "schema_version": 1,
        "tlp": tlp.upper() if tlp.upper() in _TLP_IDS else "TLP:AMBER",
        "model": payload,
    }


def export_graphml(model: Mapping[str, Any]) -> str:
    """GraphML (Gephi/yEd) da nodi/archi, con attributi tipizzati e redatti."""

    ns = "http://graphml.graphdrawing.org/xmlns"
    ET.register_namespace("", ns)
    root = ET.Element(f"{{{ns}}}graphml")
    node_keys = [
        ("label", "string"), ("type", "string"), ("kind", "string"),
        ("scanned", "boolean"), ("verdict", "string"), ("score", "double"),
        ("findings_count", "int"), ("confidence", "string"),
        ("provenance", "string"),
    ]
    edge_keys = [
        ("kind", "string"), ("strength", "string"), ("confidence", "string"),
        ("label", "string"), ("reason", "string"), ("provenance", "string"),
    ]
    for domain, keys in (("node", node_keys), ("edge", edge_keys)):
        for name, attr_type in keys:
            ET.SubElement(root, f"{{{ns}}}key", {
                "id": f"{domain}_{name}", "for": domain,
                "attr.name": name, "attr.type": attr_type,
            })
    graph = ET.SubElement(root, f"{{{ns}}}graph", {
        "id": "osintr", "edgedefault": "directed",
    })

    def clean(value: Any, limit: int = 500) -> str:
        text = redact_text(value, limit)
        return "".join(ch for ch in text if ch in "\t\n\r" or ord(ch) >= 32)

    def add_data(parent: Any, domain: str, name: str, value: Any) -> None:
        if value is None or value == "":
            return
        if isinstance(value, float) and not math.isfinite(value):
            return
        data = ET.SubElement(parent, f"{{{ns}}}data", {"key": f"{domain}_{name}"})
        if isinstance(value, bool):
            data.text = "true" if value else "false"
        elif isinstance(value, (int, float)):
            data.text = repr(value)
        else:
            data.text = clean(value)

    seen: set[str] = set()
    for node in _values(model.get("nodes")):
        if not isinstance(node, Mapping):
            continue
        node_id = clean(node.get("id"), 200)
        if not node_id or node_id in seen:
            continue
        seen.add(node_id)
        element = ET.SubElement(graph, f"{{{ns}}}node", {"id": node_id})
        for name, _ in node_keys:
            value = node.get(name)
            if name == "scanned":
                value = bool(value)
            add_data(element, "node", name, value)
    for index, edge in enumerate(_values(model.get("edges"))):
        if not isinstance(edge, Mapping):
            continue
        source, target = clean(edge.get("source"), 200), clean(edge.get("target"), 200)
        if source not in seen or target not in seen:
            continue
        element = ET.SubElement(graph, f"{{{ns}}}edge", {
            "id": f"e{index}", "source": source, "target": target,
        })
        for name, _ in edge_keys:
            add_data(element, "edge", name, edge.get(name))
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def export_jsonl(model: Mapping[str, Any]) -> str:
    """JSONL: un evento timeline per riga + righe finding/nodo tipizzate."""

    lines: list[str] = []
    for record, section in (("timeline", "timeline"), ("finding", "findings")):
        for item in _values(model.get(section)):
            if isinstance(item, Mapping):
                payload = _safe_json(dict(item))
                lines.append(json.dumps(
                    {"record": record, **(payload if isinstance(payload, dict) else {})},
                    ensure_ascii=False, allow_nan=False,
                ))
    for node in _values(model.get("nodes")):
        if isinstance(node, Mapping):
            lines.append(json.dumps(_safe_json({
                "record": "entity",
                "id": node.get("id"),
                "label": node.get("label"),
                "type": node.get("type"),
                "kind": node.get("kind"),
                "verdict": node.get("verdict"),
                "score": node.get("score"),
                "confidence": node.get("confidence"),
                "provenance": node.get("provenance"),
            }), ensure_ascii=False, allow_nan=False))
    return "\n".join(lines) + ("\n" if lines else "")


FORMATS = ("html", "stix", "misp", "csv", "json", "jsonl", "graphml")


def render_export(model: Mapping[str, Any], fmt: str, *, tlp: str = "TLP:AMBER",
                  csv_section: str = "entities", lang: str = "it") -> str:
    """Testo export per formato (html delegato al renderer presentazione)."""

    fmt = fmt.lower()
    if fmt == "html":
        from ..presentation.html_report import render_html_report

        return render_html_report(model, lang=lang)
    if fmt == "stix":
        return json.dumps(export_stix(model, tlp=tlp), indent=2, ensure_ascii=False)
    if fmt == "misp":
        return json.dumps(export_misp(model, tlp=tlp), indent=2, ensure_ascii=False)
    if fmt == "csv":
        return export_csv(model, section=csv_section)
    if fmt == "json":
        return json.dumps(export_json(model, tlp=tlp), indent=2,
                          ensure_ascii=False, sort_keys=True, allow_nan=False)
    if fmt == "jsonl":
        return export_jsonl(model)
    if fmt == "graphml":
        return export_graphml(model)
    raise ValueError(
        f"formato export non supportato: {fmt} (usa {', '.join(FORMATS)})"
    )


__all__ = [
    "FORMATS",
    "export_csv",
    "export_graphml",
    "export_json",
    "export_jsonl",
    "export_misp",
    "export_stix",
    "render_export",
]
