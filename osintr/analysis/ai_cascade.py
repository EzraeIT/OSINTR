"""Cascata pivot assistita da IA (0.18.12): l'IA propone, le regole decidono.

Durante la cascata, prima di selezionare il prossimo blocco di target,
l'IA puo' proporre una pertinenza (0-100) per i candidati gia' scoperti
ed ammessi dalle regole, con motivazione e citazioni. Il motore pivot
applica la proposta solo come riordino dentro fasce deterministiche
(profondita', forza del collegamento, classe di identificatore): non
puo' includere o escludere target, non cambia tetti per tipo, budget,
punteggi o verdetti, e ogni citazione deve corrispondere esattamente a
un riferimento fornito dal motore (citazioni inventate = proposta
scartata). Senza IA, con IA in errore/timeout o con risposta non valida,
la coda resta esattamente quella a regole.

Input all'IA: solo metadati dei candidati (valore, tipo, provenienza,
fonte, motivo, confidenza) e sintesi dei nodi gia' scansionati. Mai
report grezzi, mai chiavi.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from .ai_insights import _call_validated, parse_ai_json

__all__ = ["build_ai_cascade_ranker", "validate_cascade_proposals"]

_MAX_RATIONALE = 500


def validate_cascade_proposals(
    parsed: Mapping[str, Any],
    allowed: Mapping[str, Sequence[str]],
) -> list[dict[str, Any]] | None:
    """Valida le proposte IA contro candidati e citazioni ammesse.

    ``allowed``: chiave candidato -> riferimenti citabili esatti.
    Restituisce None se lo schema e' invalido (il provider successivo
    della catena viene provato); le singole proposte con chiave ignota,
    pertinenza fuori range o citazioni non ammesse vengono scartate,
    non fanno fallire l'intera risposta.
    """

    items = parsed.get("proposte")
    if not isinstance(items, list):
        return None
    proposals: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        key = str(item.get("key") or "")
        if key not in allowed or key in seen:
            continue
        relevance = item.get("pertinenza")
        if isinstance(relevance, bool) or not isinstance(relevance, (int, float)):
            continue
        relevance_value = float(relevance)
        if not math.isfinite(relevance_value) or not 0 <= relevance_value <= 100:
            continue
        relevance = int(round(relevance_value))
        rationale = re.sub(
            r"[\x00-\x1f\x7f]+", " ", str(item.get("motivazione") or "")
        ).strip()[:_MAX_RATIONALE]
        if not rationale:
            continue
        allowed_refs = set(allowed[key])
        raw_citations = item.get("citazioni")
        if not isinstance(raw_citations, list):
            continue
        citations = list(dict.fromkeys(
            ref for ref in raw_citations
            if isinstance(ref, str) and ref in allowed_refs
        ))
        if not citations:
            continue
        seen.add(key)
        proposals.append(
            {
                "key": key,
                "relevance": relevance,
                "rationale": rationale,
                "citations": citations[:5],
            }
        )
    return proposals


def build_ai_cascade_ranker(chain: Any) -> Callable[..., dict[str, Any]]:
    """Ranker per PivotEngine sulla catena AI esistente (fallback provider).

    Citazioni e chiavi candidato viaggiano come ID brevi (C1..., K1...):
    il prompt non viene mai troncato a meta' JSON, una chiave lunga non
    viene tagliata in silenzio e gli ID validati sono ritradotti nelle
    chiavi/riferimenti esatti del motore. Se 60 candidati non entrano nel
    budget prompt, gli ultimi sono dichiarati in ``omitted_keys`` e il
    motore li ripropone in un'ondata successiva, non li marca ranked.
    """

    def ranker(
        candidates: Sequence[Mapping[str, Any]],
        context: Mapping[str, Any],
    ) -> dict[str, Any]:
        def clean(value: Any, limit: int) -> str:
            return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]

        citation_ids: dict[str, list[str]] = {}
        id_to_exact: dict[str, str] = {}
        candidate_ids: dict[str, str] = {}
        id_to_key: dict[str, str] = {}
        counter = 0
        for index, cand in enumerate(candidates, start=1):
            key = str(cand.get("key") or "")
            candidate_ids[key] = f"K{index}"
            id_to_key[f"K{index}"] = key
            refs = [str(r) for r in (cand.get("citation_refs") or [])][:5]
            ids = []
            for ref in refs:
                counter += 1
                cid = f"C{counter}"
                ids.append(cid)
                id_to_exact[cid] = ref
            citation_ids[key] = ids

        scanned = []
        for node in list(context.get("scanned") or [])[:15]:
            if isinstance(node, Mapping):
                scanned.append({
                    "target": clean(node.get("target"), 100),
                    "tipo": clean(node.get("type"), 40),
                    "stato": clean(node.get("status"), 40),
                    "verdetto": clean(node.get("verdict"), 40),
                })
        base_payload: dict[str, Any] = {
            "contesto": {
                "seed": [clean(x, 100) for x in list(context.get("seeds") or [])[:5]],
                "gia_scansionati": scanned,
            },
            "candidati": [],
        }
        instruction = (
            "Sei un analista OSINT. Qui sotto ci sono target gia' scoperti "
            "e ammessi dalle regole deterministiche di una cascata pivot. "
            "Proponi SOLO una priorita' di scansione: per ciascun candidato "
            "che ritieni piu' o meno pertinente al seed, dai pertinenza "
            "0-100 (100 = scansionare per primo), motivazione massimo 8 parole in "
            "italiano e citazioni copiate ESATTAMENTE da citazioni_ammesse "
            "del candidato (ID brevi tipo C1). Non puoi aggiungere target, "
            "escluderne, ne' giudicare colpevolezza: un nome simile o una "
            "menzione debole merita pertinenza bassa. Usa solo i dati "
            "forniti, non inventare fatti. Rispondi SOLO con JSON valido: "
            '{"proposte": [{"key": "...", "pertinenza": 0, '
            '"motivazione": "...", "citazioni": ["C1"]}]}.\n\nDATI:\n'
        )
        max_prompt = 6000
        included: list[Mapping[str, Any]] = []
        for cand in candidates:
            key = str(cand.get("key") or "")
            item = {
                "key": candidate_ids[key],
                "valore": clean(cand.get("value"), 160),
                "tipo": clean(cand.get("type"), 40),
                "profondita": cand.get("depth"),
                "forza": clean(cand.get("strength"), 20),
                "confidenza": clean(cand.get("confidence"), 20),
                "da": clean(cand.get("from_target"), 120),
                "fonte": clean(cand.get("source"), 60),
                "motivo": clean(cand.get("reason"), 90),
                "citazioni_ammesse": citation_ids.get(key, []),
            }
            trial = dict(base_payload)
            trial["candidati"] = [*base_payload["candidati"], item]
            encoded = json.dumps(trial, ensure_ascii=False, default=str)
            if included and len(instruction) + len(encoded) > max_prompt:
                break
            base_payload = trial
            included.append(cand)
        prompt = instruction + json.dumps(
            base_payload, ensure_ascii=False, default=str
        )
        included_keys = [str(c.get("key") or "") for c in included]
        omitted_keys = [
            str(c.get("key") or "") for c in candidates
            if str(c.get("key") or "") not in set(included_keys)
        ]
        allowed_ids = {
            candidate_ids[key]: citation_ids.get(key, [])
            for key in included_keys
        }
        validate = lambda text: validate_cascade_proposals(  # noqa: E731
            parse_ai_json(text) or {}, allowed_ids
        )
        # 0.18.40: gara parallela tra provider. Prima la catena sequenziale
        # poteva consumare tutto il timeout su Gemini (5 modelli x 2 giri)
        # senza mai raggiungere Groq/OpenRouter: sul telefono v49 ranking
        # IA in timeout 45s con soli 3 candidati. Ora tutti i provider
        # configurati partono insieme, vince la prima risposta valida
        # entro la deadline; gli altri thread daemon vengono abbandonati
        # e il loro esito tardivo ignorato. Nessun candidato escluso:
        # inclusione/verdetto restano a regole come prima.
        deadline = float(context.get("timeout_seconds") or 30.0)
        deadline = max(1.0, min(deadline, 45.0))
        ordered = []
        getter = getattr(chain, "_ordered", None)
        if callable(getter):
            try:
                ordered = list(getter())
            except Exception:
                ordered = []
        if len(ordered) > 1:
            results: dict[str, Any] = {}
            lock = threading.Lock()
            done = threading.Event()

            def race(name: str, source: Any) -> None:
                try:
                    complete = getattr(source, "complete", None)
                    if complete is None:
                        return
                    result = complete(prompt, "ai_cascade_priority")
                    if not getattr(result, "ok", False):
                        return
                    data = getattr(result, "data", None)
                    text = data.get("analysis") if isinstance(data, Mapping) else ""
                    validated = validate(text if isinstance(text, str) else "")
                    if not validated:
                        return
                    with lock:
                        if not results:
                            results.update({
                                "status": "ok", "provider": name,
                                "model_used": data.get("model_used") if isinstance(data, Mapping) else None,
                                "validated": validated,
                                "provider_tentati": [{"provider": name, "esito": "ok", "dettaglio": "gara parallela cascata"}],
                            })
                            done.set()
                except Exception:
                    return

            threads = [
                threading.Thread(target=race, args=(name, source), daemon=True,
                                 name=f"osintr-ai-race-{name}")
                for name, source in ordered
            ]
            for thread in threads:
                thread.start()
            done.wait(deadline)
            if results:
                outcome = results
            else:
                outcome = {
                    "status": "error",
                    "error": f"timeout IA cascata {deadline:.0f}s in gara parallela provider: ordine a regole",
                    "provider_tentati": [],
                }
        else:
            outcome = _call_validated(
                chain, prompt, "ai_cascade_priority", validate
            )
        if outcome["status"] != "ok":
            return {
                "status": outcome["status"],
                "error": outcome.get("error") or "IA non disponibile.",
                "provider": outcome.get("provider"),
                "model_used": outcome.get("model_used"),
                "proposals": [],
                "considered_keys": included_keys,
                "omitted_keys": omitted_keys,
            }
        proposals = []
        for proposal in outcome["validated"] or []:
            exact_key = id_to_key.get(str(proposal.get("key") or ""))
            if not exact_key:
                continue
            proposals.append({
                **proposal,
                "key": exact_key,
                "citations": [
                    id_to_exact[cid] for cid in proposal.get("citations") or []
                    if cid in id_to_exact
                ],
            })
        return {
            "status": "ok",
            "provider": outcome.get("provider"),
            "model_used": outcome.get("model_used"),
            "provider_tentati": outcome.get("provider_tentati", []),
            "proposals": proposals,
            "considered_keys": included_keys,
            "omitted_keys": omitted_keys,
        }

    return ranker
