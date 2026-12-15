"""Export interoperabili dal modello grafo: STIX 2.1, MISP, CSV, JSONL.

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
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from .graph_model import redact_text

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
        label = redact_text(node.get("label"), 300)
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
                    "x_osintr_provenance": redact_text(node.get("provenance"), 300),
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
            description = redact_text(node.get("provenance"), 300)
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
                "x_osintr_provenance": redact_text(edge.get("provenance"), 300),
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
                        redact_text(finding.get(f), 500)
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
                        redact_text(labels.get(str(edge.get("source")), edge.get("source")), 300),
                        redact_text(labels.get(str(edge.get("target")), edge.get("target")), 300),
                        redact_text(edge.get("kind"), 60),
                        redact_text(edge.get("strength"), 60),
                        redact_text(edge.get("confidence"), 60),
                        redact_text(edge.get("label"), 200),
                        redact_text(edge.get("reason"), 500),
                        redact_text(edge.get("provenance"), 300),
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
                        redact_text(node.get("label"), 300),
                        redact_text(node.get("type"), 80),
                        redact_text(node.get("kind"), 40),
                        "si" if node.get("scanned") else "no",
                        redact_text(node.get("verdict"), 60),
                        node.get("score") if node.get("score") is not None else "",
                        node.get("findings_count", 0),
                        redact_text(node.get("confidence"), 40),
                        redact_text(node.get("provenance"), 300),
                    ]
                )
    return buffer.getvalue()


def export_jsonl(model: Mapping[str, Any]) -> str:
    """JSONL: un evento timeline per riga + righe finding/nodo tipizzate."""

    lines: list[str] = []
    for event in _values(model.get("timeline")):
        if isinstance(event, Mapping):
            lines.append(
                json.dumps(
                    {"record": "timeline", **{k: redact_text(v, 500) for k, v in event.items()}},
                    ensure_ascii=False,
                )
            )
    for finding in _values(model.get("findings")):
        if isinstance(finding, Mapping):
            lines.append(
                json.dumps(
                    {
                        "record": "finding",
                        **{
                            k: (redact_text(v, 500) if isinstance(v, str) else v)
                            for k, v in finding.items()
                        },
                    },
                    ensure_ascii=False,
                )
            )
    for node in _values(model.get("nodes")):
        if isinstance(node, Mapping):
            lines.append(
                json.dumps(
                    {
                        "record": "entity",
                        "label": redact_text(node.get("label"), 300),
                        "type": node.get("type"),
                        "kind": node.get("kind"),
                        "verdict": node.get("verdict"),
                        "score": node.get("score"),
                        "confidence": node.get("confidence"),
                        "provenance": redact_text(node.get("provenance"), 300),
                    },
                    ensure_ascii=False,
                )
            )
    return "\n".join(lines) + ("\n" if lines else "")


FORMATS = ("html", "stix", "misp", "csv", "jsonl")


def render_export(model: Mapping[str, Any], fmt: str, *, tlp: str = "TLP:AMBER",
                  csv_section: str = "entities") -> str:
    """Testo export per formato (html delegato al renderer presentazione)."""

    fmt = fmt.lower()
    if fmt == "html":
        from ..presentation.html_report import render_html_report

        return render_html_report(model)
    if fmt == "stix":
        return json.dumps(export_stix(model, tlp=tlp), indent=2, ensure_ascii=False)
    if fmt == "misp":
        return json.dumps(export_misp(model, tlp=tlp), indent=2, ensure_ascii=False)
    if fmt == "csv":
        return export_csv(model, section=csv_section)
    if fmt == "jsonl":
        return export_jsonl(model)
    raise ValueError(
        f"formato export non supportato: {fmt} (usa {', '.join(FORMATS)})"
    )


__all__ = [
    "FORMATS",
    "export_csv",
    "export_jsonl",
    "export_misp",
    "export_stix",
    "render_export",
]
