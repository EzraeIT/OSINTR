"""IA che propone e spiega; le regole decidono punteggio e verdetto.

Tre funzioni opt-in (flag CLI ``--ai-explain`` / ``--ai-entities`` /
``--ai-pivot``), tutte sulla catena esistente Gemini -> Groq ->
OpenRouter:

1. ``explain_verdict``: riassunto investigativo italiano del verdetto
   gia' calcolato dalle regole, con evidenze citate e limiti. Sezione
   separata "Sintesi AI": non cambia score ne' verdetto.
2. ``resolve_entities``: su coppie candidate (nomi simili, societa'
   collegate) valutazione strutturata JSON validata contro schema:
   probabile/possibile/improbabile, confidenza, motivazione, evidenze
   citate, cosa manca per confermare. Risposte malformate scartate.
3. ``suggest_pivots``: ranking suggerito delle entita' pivot e falsi
   positivi probabili. Solo suggerimento: la coda a regole non cambia
   senza il flag esplicito, e anche con il flag l'ordine a regole
   resta registrato accanto al suggerimento.

Guardrail: input = solo evidenze gia' raccolte (troncate), niente fatti
inventati richiesti, output validato, timeout ereditato dal client HTTP
e dalla catena retry esistente, disattivabile (default spento), nessuna
chiave AI = sezione saltata con messaggio italiano, mai errore bloccante.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

__all__ = [
    "advanced_analysis",
    "explain_verdict",
    "resolve_entities",
    "suggest_pivots",
    "entity_candidates",
    "parse_ai_json",
    "render_ai_section",
]

_MAX_EVIDENCE_CHARS = 12000
_VERDICT_LEVELS = {"probabile", "possibile", "improbabile"}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _evidence_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)[
        :_MAX_EVIDENCE_CHARS
    ]


def _balanced_json_object(text: str) -> str | None:
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return None


def parse_ai_json(text: Any) -> dict[str, Any] | None:
    """Estrae JSON AI tollerando markdown e piccoli difetti comuni."""
    if isinstance(text, Mapping):
        return dict(text)
    if not isinstance(text, str) or not text.strip():
        return None
    cleaned = text.strip().replace("\u201c", '"').replace("\u201d", '"')
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL | re.I)
    candidate = fence.group(1) if fence else _balanced_json_object(cleaned)
    if not candidate:
        return None
    variants = [candidate]
    # Virgole finali e costanti Python sono difetti frequenti dei modelli.
    repaired = re.sub(r",\s*([}\]])", r"\1", candidate)
    repaired = re.sub(r"\bTrue\b", "true", repaired)
    repaired = re.sub(r"\bFalse\b", "false", repaired)
    repaired = re.sub(r"\bNone\b", "null", repaired)
    if repaired != candidate:
        variants.append(repaired)
    for variant in variants:
        try:
            parsed = json.loads(variant)
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _call(chain: Any, prompt: str, source_id: str) -> dict[str, Any]:
    """Chiama la catena AI; esito sempre dict con status italiano."""

    complete = getattr(chain, "complete", None)
    if complete is None:
        return {
            "status": "skipped",
            "error": "Nessun provider AI configurato: sezione AI saltata.",
        }
    try:
        result = complete(prompt, source_id)
    except Exception as exc:  # timeout/rete: mai bloccare la scansione
        return {
            "status": "error",
            "error": (
                "Chiamata AI fallita (rete o timeout): la scansione "
                f"continua senza la sezione AI. Dettaglio: "
                f"{type(exc).__name__}: {str(exc)[:300]}"
            ),
        }
    status = getattr(getattr(result, "status", None), "status", "")
    data = getattr(result, "data", None)
    if getattr(result, "ok", False) and isinstance(data, Mapping):
        return {
            "status": "ok",
            "text": str(data.get("analysis") or ""),
            "provider": data.get("provider"),
            "model_used": data.get("model_used"),
        }
    error = getattr(getattr(result, "status", None), "error", "") or ""
    return {
        "status": "skipped" if status == "skipped" else "error",
        "error": str(error) or "Sintesi AI non disponibile.",
    }


def _call_validated(chain: Any, prompt: str, source_id: str, validate: Any) -> dict[str, Any]:
    """Chiama provider in ordine finche' uno supera lo schema."""
    complete_validated = getattr(chain, "complete_validated", None)
    if complete_validated is not None:
        try:
            result = complete_validated(prompt, source_id, validate)
        except Exception as exc:
            return {"status": "error", "error": f"Chiamata AI fallita ({type(exc).__name__}): scansione continua.", "provider_tentati": []}
        attempts = []
        metadata = getattr(result, "metadata", {}) or {}
        if isinstance(metadata, Mapping):
            attempts = list(metadata.get("provider_tentati") or [])
        data = getattr(result, "data", None)
        if getattr(result, "ok", False) and isinstance(data, Mapping):
            return {
                "status": "ok",
                "text": str(data.get("analysis") or ""),
                "provider": data.get("provider"),
                "model_used": data.get("model_used"),
                "validated": data.get("validated"),
                "provider_tentati": list(data.get("provider_tentati") or attempts),
            }
        status = getattr(getattr(result, "status", None), "status", "")
        error = getattr(getattr(result, "status", None), "error", "") or ""
        return {
            "status": "skipped" if status == "skipped" else "error",
            "error": str(error) or "Sintesi AI non disponibile.",
            "provider_tentati": attempts,
        }
    outcome = _call(chain, prompt, source_id)
    if outcome["status"] != "ok":
        return {**outcome, "provider_tentati": [{"provider": outcome.get("provider") or "sconosciuto", "esito": outcome["status"], "dettaglio": str(outcome.get("error") or "")[:200]}]}
    validated = validate(outcome["text"])
    attempts = [{"provider": outcome.get("provider") or "sconosciuto", "esito": "ok" if validated else "schema_non_valido", "dettaglio": "schema valido" if validated else "risposta non valida rispetto allo schema atteso"}]
    if not validated:
        return {"status": "error", "error": "Risposta AI non valida rispetto allo schema atteso: scartata, scansione e verdetto a regole invariati.", "provider": outcome.get("provider"), "model_used": outcome.get("model_used"), "provider_tentati": attempts}
    return {**outcome, "validated": validated, "provider_tentati": attempts}


def _verdict_evidence(data: Mapping[str, Any]) -> dict[str, Any]:
    verdict = _mapping(data.get("verdict"))
    findings = []
    for item in _values(data.get("findings"))[:40]:
        finding = _mapping(item)
        if finding:
            findings.append(
                {
                    key: finding.get(key)
                    for key in ("code", "title", "severity", "evidence", "weight")
                    if finding.get(key) is not None
                }
            )
    return {
        "target": data.get("target") or data.get("domain") or data.get("value"),
        "type": data.get("type"),
        "verdict_rules": verdict,
        "findings": findings,
        "correlations": _values(data.get("correlations"))[:20],
        "network_verdict": data.get("network_verdict"),
        "nodes": [
            {
                "target": node.get("target"),
                "type": node.get("type"),
                "verdict": node.get("verdict"),
                "reason": node.get("reason"),
            }
            for node in _values(data.get("nodes"))[:25]
            if isinstance(node, Mapping)
        ],
    }


def explain_verdict(chain: Any, data: Mapping[str, Any]) -> dict[str, Any]:
    """Spiegazione investigativa del verdetto a regole (non lo cambia)."""

    evidence = _verdict_evidence(data)
    prompt = (
        "Sei un analista OSINT. Il verdetto qui sotto e' gia' stato calcolato "
        "da regole deterministiche: NON ricalcolarlo e NON cambiarlo. "
        "Scrivi in italiano un riassunto investigativo breve (max 250 parole) "
        "in tre parti: 1) perche' il verdetto e' questo, citando le evidenze "
        "concrete presenti nei dati; 2) contraddizioni o limiti (fonti "
        "mancanti, omonimie, infrastruttura condivisa); 3) prossimi passi "
        "di verifica consigliati. Non inventare fatti non presenti nei dati. "
        "Se un dato manca, dillo.\n\nEVIDENZE:\n" + _evidence_json(evidence)
    )
    outcome = _call(chain, prompt, "ai_explain")
    if outcome["status"] != "ok":
        return {"kind": "explain", **outcome}
    return {
        "kind": "explain",
        "status": "ok",
        "provider": outcome.get("provider"),
        "model_used": outcome.get("model_used"),
        "text": outcome["text"].strip(),
        "note": (
            "Sintesi AI esplicativa: punteggio e verdetto restano quelli "
            "calcolati dalle regole deterministiche."
        ),
    }


def entity_candidates(
    reports: Mapping[str, Mapping[str, Any]],
    correlations: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Coppie candidate per la risoluzione entita' (nomi simili/collegati)."""

    candidates: list[dict[str, Any]] = []
    for item in correlations:
        if "Nome simile" in str(item.get("type") or ""):
            candidates.append(
                {
                    "kind": "nome_simile",
                    "value": item.get("value"),
                    "targets": _values(item.get("targets")),
                    "strength": item.get("strength"),
                }
            )
    # Persone/societa' presenti in piu' report con stesso nome normalizzato.
    from .correlation import extract_fingerprints

    owners: dict[str, set[str]] = {}
    for target, data in reports.items():
        _, weak = extract_fingerprints(target, data)
        for kind, value in weak:
            if kind == "Nome persona":
                owners.setdefault(value, set()).add(target)
    for name, targets in sorted(owners.items()):
        if len(targets) >= 2:
            candidates.append(
                {
                    "kind": "stesso_nome",
                    "value": name,
                    "targets": sorted(targets),
                    "strength": "weak",
                    "note": "omonimia possibile: nome identico non prova identita'",
                }
            )
    return candidates[:20]


def _validate_entity_result(parsed: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    items = parsed.get("valutazioni")
    if not isinstance(items, list):
        return None
    validated = []
    for item in items:
        if not isinstance(item, Mapping):
            return None
        level = str(item.get("esito") or "").strip().lower()
        if level not in _VERDICT_LEVELS:
            return None
        try:
            confidence = float(item.get("confidenza"))
        except (TypeError, ValueError):
            return None
        if not 0.0 <= confidence <= 1.0:
            return None
        validated.append(
            {
                "candidato": str(item.get("candidato") or "")[:300],
                "esito": level,
                "confidenza": round(confidence, 2),
                "motivazione": str(item.get("motivazione") or "")[:1000],
                "evidenze_citate": [
                    str(value)[:300]
                    for value in _values(item.get("evidenze_citate"))[:10]
                ],
                "cosa_manca_per_confermare": str(
                    item.get("cosa_manca_per_confermare") or ""
                )[:500],
            }
        )
    return validated


def resolve_entities(
    chain: Any,
    candidates: Sequence[Mapping[str, Any]],
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Valutazione strutturata delle coppie candidate, schema validato."""

    if not candidates:
        return {
            "kind": "entities",
            "status": "skipped",
            "error": (
                "Nessuna coppia candidata (nomi simili o stesso nome in "
                "piu' target): risoluzione entita' AI non necessaria."
            ),
            "valutazioni": [],
        }
    prompt = (
        "Sei un analista OSINT. Valuta se le coppie candidate qui sotto "
        "indicano plausibilmente la stessa persona/societa', usando SOLO le "
        "evidenze fornite. Rispondi SOLO con JSON valido, senza testo fuori, "
        'con questa forma: {"valutazioni": [{"candidato": "...", '
        '"esito": "probabile|possibile|improbabile", "confidenza": 0.0, '
        '"motivazione": "...", "evidenze_citate": ["..."], '
        '"cosa_manca_per_confermare": "..."}]}. '
        "Un nome simile o identico da solo NON basta per 'probabile': "
        "servono evidenze convergenti (ruolo, societa', luogo, identificatori). "
        "Non inventare fatti.\n\nCANDIDATI:\n"
        + _evidence_json({"candidati": list(candidates), "evidenze": evidence or {}})
    )
    outcome = _call_validated(
        chain,
        prompt,
        "ai_entities",
        lambda text: _validate_entity_result(parse_ai_json(text) or {}),
    )
    if outcome["status"] != "ok":
        return {"kind": "entities", **outcome, "valutazioni": []}
    validated = outcome["validated"]
    return {
        "kind": "entities",
        "status": "ok",
        "provider": outcome.get("provider"),
        "model_used": outcome.get("model_used"),
        "valutazioni": validated,
        "provider_tentati": outcome.get("provider_tentati", []),
        "note": (
            "Valutazione AI consultiva: non crea collegamenti provati e "
            "non modifica punteggio o verdetto."
        ),
    }


def _validate_pivot_suggestion(
    parsed: Mapping[str, Any],
) -> dict[str, Any] | None:
    ranking = parsed.get("ranking")
    if not isinstance(ranking, list):
        return None
    validated_ranking = []
    for item in ranking:
        if not isinstance(item, Mapping) or not str(item.get("entita") or ""):
            return None
        validated_ranking.append(
            {
                "entita": str(item.get("entita"))[:300],
                "motivo": str(item.get("motivo") or "")[:500],
            }
        )
    false_positives = [
        {
            "entita": str(item.get("entita"))[:300],
            "motivo": str(item.get("motivo") or "")[:500],
        }
        for item in _values(parsed.get("falsi_positivi_probabili"))
        if isinstance(item, Mapping) and str(item.get("entita") or "")
    ]
    return {"ranking": validated_ranking, "falsi_positivi_probabili": false_positives}


def suggest_pivots(
    chain: Any, entities: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Ranking suggerito + falsi positivi probabili (solo suggerimento)."""

    if not entities:
        return {
            "kind": "pivot_suggestion",
            "status": "skipped",
            "error": "Nessuna entita' pivot scoperta: suggerimento AI non necessario.",
            "ranking": [],
            "falsi_positivi_probabili": [],
        }
    prompt = (
        "Sei un analista OSINT. Qui sotto ci sono entita' scoperte da un "
        "pivot automatico, gia' ordinate da regole deterministiche "
        "(identificatori forti prima, persone per ultime). Suggerisci un "
        "ranking di priorita' investigativa e segnala i falsi positivi "
        "probabili (infrastruttura condivisa, nomi generici, omonimie). "
        "Rispondi SOLO con JSON valido: "
        '{"ranking": [{"entita": "...", "motivo": "..."}], '
        '"falsi_positivi_probabili": [{"entita": "...", "motivo": "..."}]}. '
        "Usa solo le entita' elencate, non inventarne altre.\n\nENTITA':\n"
        + _evidence_json({"entita": list(entities)[:40]})
    )
    outcome = _call_validated(
        chain,
        prompt,
        "ai_pivot",
        lambda text: _validate_pivot_suggestion(parse_ai_json(text) or {}),
    )
    if outcome["status"] != "ok":
        return {
            "kind": "pivot_suggestion",
            **outcome,
            "ranking": [],
            "falsi_positivi_probabili": [],
        }
    validated = outcome["validated"]
    return {
        "kind": "pivot_suggestion",
        "status": "ok",
        "provider": outcome.get("provider"),
        "model_used": outcome.get("model_used"),
        **validated,
        "provider_tentati": outcome.get("provider_tentati", []),
        "note": (
            "Suggerimento AI: la coda pivot a regole non e' stata "
            "modificata; valuta tu se seguire questo ordine."
        ),
    }



def _advanced_evidence(
    data: Mapping[str, Any],
    reports: Mapping[str, Mapping[str, Any]] | None,
    correlations: Sequence[Mapping[str, Any]],
    entities: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], set[str]]:
    """Evidenze citabili: ogni citazione AI deve esistere in questo registro."""
    all_reports: dict[str, Mapping[str, Any]] = dict(reports or {})
    if not all_reports and data.get("target"):
        all_reports[str(data["target"])] = data
    citations: dict[str, str] = {}
    targets: list[dict[str, Any]] = []
    for target, report in list(all_reports.items())[:25]:
        citations[f"target:{target}"] = f"target {target} tipo {report.get('type')}"
        verdict = _mapping(report.get("verdict"))
        if verdict:
            citations[f"verdict:{target}"] = (
                f"verdetto a regole {verdict.get('verdict')} "
                f"score {verdict.get('score')} per {target}"
            )
        findings = []
        for finding in _values(report.get("findings"))[:40]:
            item = _mapping(finding)
            code = str(item.get("code") or "")
            if not code:
                continue
            cid = f"finding:{target}:{code}"
            citations[cid] = f"finding {code} su {target}: {item.get('title') or ''}"
            findings.append({"citazione": cid, "code": code, "title": item.get("title"), "severity": item.get("severity"), "confidence": item.get("confidence")})
        sources = []
        statuses = report.get("source_status")
        if isinstance(statuses, Mapping):
            for source, detail in list(statuses.items())[:60]:
                status = detail.get("status") if isinstance(detail, Mapping) else detail
                reason = detail.get("reason") or detail.get("error") if isinstance(detail, Mapping) else ""
                cid = f"source:{target}:{source}"
                citations[cid] = f"fonte {source} su {target}: {status} {reason or ''}".strip()
                sources.append({"citazione": cid, "source": source, "status": status, "reason": reason})
        targets.append({
            "target": target,
            "type": report.get("type"),
            "verdict_rules": verdict,
            "performance": _mapping(report.get("performance")),
            "findings": findings,
            "sources": sources,
        })
    corr = []
    for index, item in enumerate(_values(correlations)[:30]):
        entry = _mapping(item)
        cid = f"correlation:{index}:{entry.get('type')}:{entry.get('value')}"
        citations[cid] = f"correlazione {entry.get('type')}={entry.get('value')} target {entry.get('targets')}"
        corr.append({"citazione": cid, **{k: entry.get(k) for k in ("type", "value", "targets", "strength", "reason", "provenance")}})
    ents = []
    for item in _values(entities)[:40]:
        entry = _mapping(item)
        value = str(entry.get("value") or "")
        if not value:
            continue
        cid = f"entity:{value}"
        citations[cid] = f"entita' scoperta {value} da {entry.get('from_target')} via {entry.get('source')}"
        ents.append({"citazione": cid, **{k: entry.get(k) for k in ("value", "type", "from_target", "source", "reason", "confidence", "strength", "depth")}})
    candidates = entity_candidates(all_reports, correlations) if all_reports else []
    evidence = {
        "targets": targets,
        "network_verdict": data.get("network_verdict"),
        "nodes": _verdict_evidence(data).get("nodes", []),
        "correlations": corr,
        "entities_discovered": ents,
        "entity_candidates": candidates,
        "citazioni_valide": citations,
    }
    return evidence, set(citations)


def _clean_citations(value: Any, allowed: set[str]) -> tuple[list[str], int]:
    valid: list[str] = []
    removed = 0
    if isinstance(value, str):
        value = [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
    for item in _values(value)[:10]:
        citation = str(item)
        if citation in allowed and citation not in valid:
            valid.append(citation)
        elif citation not in allowed:
            removed += 1
    return valid, removed


def _validate_advanced(parsed: Mapping[str, Any], allowed: set[str]) -> dict[str, Any] | None:
    if not isinstance(parsed, Mapping):
        return None
    parsed = dict(parsed)
    # Alias comuni dei modelli: normalizzati, mai inventati.
    aliases = {
        "sintesi_caso": ("sintesi", "summary", "case_summary", "riassunto"),
        "confronto_fonti": ("confronto", "source_comparison", "fonti"),
        "contraddizioni": ("contradictions", "incongruenze"),
        "risoluzione_entita": ("entita", "entity_resolution", "risoluzione"),
        "prossimi_pivot": ("pivot", "next_pivots", "prossimi_passi"),
        "controllo_qualita": ("qualita", "quality_control", "problemi"),
        "limiti": ("limits", "limitazioni"),
    }
    for canonical, names in aliases.items():
        if canonical not in parsed:
            for name in names:
                if name in parsed:
                    parsed[canonical] = parsed[name]
                    break
    if not isinstance(parsed.get("sintesi_caso"), str) or not str(parsed["sintesi_caso"]).strip():
        return None
    removed = 0

    def items(key: str, fields: tuple[str, ...]) -> list[dict[str, Any]] | None:
        nonlocal removed
        raw = parsed.get(key, [])
        if isinstance(raw, Mapping):
            raw = [raw]
        if not isinstance(raw, list):
            return None
        out: list[dict[str, Any]] = []
        for entry in raw[:20]:
            if isinstance(entry, str):
                entry = {fields[-1]: entry, "citazioni": []}
            if not isinstance(entry, Mapping):
                continue
            citations, bad = _clean_citations(entry.get("citazioni"), allowed)
            removed += bad
            if not citations:
                continue  # affermazione senza citazione valida: scartata
            field_aliases = {"tema": ("argomento", "topic"), "osservazione": ("descrizione", "observation", "nota"), "descrizione": ("osservazione", "description"), "come_verificare": ("verifica", "azione"), "problema": ("issue", "descrizione"), "gravita": ("severity", "priorita"), "azione": ("come_verificare", "action")}
            item = {}
            for field in fields:
                value = entry.get(field)
                if value in (None, ""):
                    for alias in field_aliases.get(field, ()):
                        if entry.get(alias) not in (None, ""):
                            value = entry.get(alias)
                            break
                item[field] = str(value or "")[:1000]
            item["citazioni"] = citations
            out.append(item)
        return out

    confronto = items("confronto_fonti", ("tema", "osservazione"))
    contraddizioni = items("contraddizioni", ("tema", "descrizione", "come_verificare"))
    qualita = items("controllo_qualita", ("problema", "gravita", "azione"))
    if confronto is None or contraddizioni is None or qualita is None:
        return None
    for item in qualita:
        if item["gravita"].lower() not in {"alta", "media", "bassa"}:
            item["gravita"] = "media"
    pivot_raw = parsed.get("prossimi_pivot", [])
    if isinstance(pivot_raw, Mapping):
        pivot_raw = [pivot_raw]
    if not isinstance(pivot_raw, list):
        return None
    pivots: list[dict[str, Any]] = []
    for entry in pivot_raw[:20]:
        if isinstance(entry, str):
            entry = {"entita_o_azione": entry, "citazioni": []}
        if not isinstance(entry, Mapping):
            continue
        citations, bad = _clean_citations(entry.get("citazioni") or entry.get("citations"), allowed)
        removed += bad
        entity_value = entry.get("entita_o_azione") or entry.get("entita") or entry.get("azione") or entry.get("entity")
        if not citations or not str(entity_value or ""):
            continue
        priority = str(entry.get("priorita") or "media").lower()
        pivots.append({
            "entita_o_azione": str(entity_value)[:300],
            "motivo": str(entry.get("motivo") or "")[:1000],
            "priorita": priority if priority in {"alta", "media", "bassa"} else "media",
            "citazioni": citations,
        })
    entities_raw = parsed.get("risoluzione_entita", [])
    if isinstance(entities_raw, Mapping):
        entities_raw = [entities_raw]
    if not isinstance(entities_raw, list):
        return None
    resolved: list[dict[str, Any]] = []
    for entry in entities_raw[:20]:
        if not isinstance(entry, Mapping):
            continue
        citations, bad = _clean_citations(entry.get("citazioni") or entry.get("citations"), allowed)
        removed += bad
        level = str(entry.get("esito") or entry.get("outcome") or "").lower()
        level = {"probable": "probabile", "possible": "possibile", "unlikely": "improbabile", "improbable": "improbabile"}.get(level, level)
        raw_confidence = entry.get("confidenza", entry.get("confidence", 0.5))
        try:
            confidence = float(str(raw_confidence).strip().rstrip("%"))
            if confidence > 1:
                confidence /= 100.0
        except (TypeError, ValueError):
            continue
        if not citations or level not in _VERDICT_LEVELS or not 0.0 <= confidence <= 1.0:
            continue
        resolved.append({
            "candidato": str(entry.get("candidato") or "")[:300],
            "esito": level,
            "confidenza": round(confidence, 2),
            "motivazione": str(entry.get("motivazione") or "")[:1000],
            "cosa_manca_per_confermare": str(entry.get("cosa_manca_per_confermare") or "")[:500],
            "citazioni": citations,
        })
    limiti = [str(x)[:500] for x in _values(parsed.get("limiti"))[:10]]
    return {
        "sintesi_caso": str(parsed["sintesi_caso"])[:3000],
        "confronto_fonti": confronto,
        "contraddizioni": contraddizioni,
        "risoluzione_entita": resolved,
        "prossimi_pivot": pivots,
        "controllo_qualita": qualita,
        "limiti": limiti,
        "citazioni_inventate_rimosse": removed,
    }


def advanced_analysis(
    chain: Any,
    data: Mapping[str, Any],
    *,
    reports: Mapping[str, Mapping[str, Any]] | None = None,
    correlations: Sequence[Mapping[str, Any]] = (),
    entities: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """IA avanzata opt-in: confronto, entita', pivot, qualita', sintesi.

    Una sola chiamata sulla catena Gemini -> Groq -> OpenRouter con
    fallback. Output strutturato separato in ``ai_insights.advanced``;
    citazioni validate contro target/fonte/finding reali; score e
    verdetto a regole mai modificati; provider falliti = sezione in
    errore, scansione continua.
    """
    evidence, allowed = _advanced_evidence(data, reports, correlations, entities)
    prompt = (
        "Sei un analista OSINT. Usa SOLO le evidenze fornite: non inventare "
        "fatti, persone, societa', date o collegamenti. Verdetto e punteggio "
        "sono gia' calcolati da regole: NON ricalcolarli, NON cambiarli, "
        "NON proporre un nuovo score. Rispondi SOLO con JSON valido con "
        "queste chiavi: sintesi_caso (stringa breve), confronto_fonti "
        "[{tema, osservazione, citazioni[]}], contraddizioni [{tema, "
        "descrizione, come_verificare, citazioni[]}], risoluzione_entita "
        "[{candidato, esito probabile|possibile|improbabile, confidenza "
        "0..1, motivazione, cosa_manca_per_confermare, citazioni[]}] "
        "(omonimia: nome uguale da solo non basta per probabile), "
        "prossimi_pivot [{entita_o_azione, motivo, priorita alta|media|bassa, "
        "citazioni[]}], controllo_qualita [{problema, gravita alta|media|bassa, "
        "azione, citazioni[]}], limiti [stringhe]. Ogni citazione deve essere "
        "copiata esattamente da citazioni_valide; se manca una citazione "
        "valida, ometti l'affermazione. Segnala fonti in errore/saltate, "
        "modalita' fast e copertura insufficiente nel controllo qualita'.\n\n"
        "EVIDENZE:\n" + _evidence_json(evidence)
    )
    outcome = _call_validated(
        chain,
        prompt,
        "ai_advanced",
        lambda text: _validate_advanced(parse_ai_json(text) or {}, allowed),
    )
    if outcome["status"] != "ok":
        return {"kind": "advanced", **outcome}
    validated = outcome["validated"]
    return {
        "kind": "advanced",
        "status": "ok",
        "provider": outcome.get("provider"),
        "model_used": outcome.get("model_used"),
        "provider_tentati": outcome.get("provider_tentati", []),
        **validated,
        "note": "Analisi AI avanzata consultiva e separata: non modifica punteggio, verdetto, correlazioni o coda pivot a regole.",
    }


def render_ai_section(ai_block: Mapping[str, Any]) -> str:
    """Testo italiano della sezione Sintesi AI (terminale/Markdown)."""

    lines = ["SINTESI AI (consultiva: verdetto e punteggio restano a regole)"]
    provider = ai_block.get("provider")
    model = ai_block.get("model_used")
    if provider or model:
        lines.append(
            f"(generata da {provider or 'sconosciuto'}"
            + (f", modello {model}" if model else "")
            + ")"
        )
    explain = _mapping(ai_block.get("explain"))
    if explain.get("status") == "ok" and explain.get("text"):
        lines.append("")
        lines.append(str(explain["text"]))
    elif explain:
        lines.append(f"Spiegazione verdetto AI: {explain.get('error', 'non disponibile')}")
    entities = _mapping(ai_block.get("entities"))
    for item in _values(entities.get("valutazioni")):
        entry = _mapping(item)
        lines.append(
            f"- Entita' {entry.get('candidato')}: {entry.get('esito')} "
            f"(confidenza {entry.get('confidenza')}) — {entry.get('motivazione')}"
        )
        if entry.get("cosa_manca_per_confermare"):
            lines.append(
                f"  Per confermare manca: {entry['cosa_manca_per_confermare']}"
            )
    if entities and entities.get("status") != "ok":
        lines.append(f"Risoluzione entita' AI: {entities.get('error', 'non disponibile')}")
    pivot = _mapping(ai_block.get("pivot_suggestion"))
    ranking = _values(pivot.get("ranking"))
    if ranking:
        lines.append("Pivot suggeriti dall'AI (ordine a regole invariato):")
        for index, item in enumerate(ranking, 1):
            entry = _mapping(item)
            lines.append(f"  {index}. {entry.get('entita')} — {entry.get('motivo')}")
    for item in _values(pivot.get("falsi_positivi_probabili")):
        entry = _mapping(item)
        lines.append(
            f"  Falso positivo probabile: {entry.get('entita')} — {entry.get('motivo')}"
        )
    if pivot and pivot.get("status") != "ok":
        lines.append(f"Suggerimento pivot AI: {pivot.get('error', 'non disponibile')}")
    advanced = _mapping(ai_block.get("advanced"))
    if advanced:
        lines.append("")
        lines.append("IA AVANZATA (consultiva, separata dal verdetto a regole)")
        if advanced.get("status") != "ok":
            lines.append(f"Analisi avanzata AI: {advanced.get('error', 'non disponibile')}")
        else:
            if advanced.get("sintesi_caso"):
                lines.append(f"Sintesi caso: {advanced['sintesi_caso']}")
            for title, key, fields in (
                ("Confronto fonti", "confronto_fonti", ("tema", "osservazione")),
                ("Contraddizioni", "contraddizioni", ("tema", "descrizione", "come_verificare")),
                ("Controllo qualita'", "controllo_qualita", ("problema", "gravita", "azione")),
            ):
                entries = _values(advanced.get(key))
                if entries:
                    lines.append(title + ":")
                    for entry in entries:
                        item = _mapping(entry)
                        text = " — ".join(str(item.get(f)) for f in fields if item.get(f))
                        lines.append(f"- {text} [{', '.join(_values(item.get('citazioni')))}]")
            for entry in _values(advanced.get("risoluzione_entita")):
                item = _mapping(entry)
                lines.append(f"- Entita' {item.get('candidato')}: {item.get('esito')} (confidenza {item.get('confidenza')}) — {item.get('motivazione')} [{', '.join(_values(item.get('citazioni')))}]")
            pivots = _values(advanced.get("prossimi_pivot"))
            if pivots:
                lines.append("Prossimi pivot motivati (suggerimento, coda a regole invariata):")
                for entry in pivots:
                    item = _mapping(entry)
                    lines.append(f"- [{item.get('priorita')}] {item.get('entita_o_azione')} — {item.get('motivo')} [{', '.join(_values(item.get('citazioni')))}]")
            for limite in _values(advanced.get("limiti")):
                lines.append(f"Limite: {limite}")
    return "\n".join(lines)
