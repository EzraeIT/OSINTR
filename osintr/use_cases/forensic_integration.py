"""Integrazione dei nuovi moduli (geospaziale, satellite, radio,
movimenti, timeline, grafi, threat intel) nel flusso dei casi forensi.

Un allegato (``attachment``) e' un dict serializzabile con forma fissa::

    {
      "kind": "triangulation" | "movement" | "geospatial" | "satellite"
              | "timeline" | "graph" | "threatintel",
      "title": str,            # titolo leggibile nel report
      "source": str,           # fonte dei dati (obbligatoria)
      "provenance": str,       # provenienza/base legittima (obbligatoria
                               # per triangolazione e movimenti)
      "case_ref": str,         # riferimento al caso (obbligatorio per
                               # triangolazione e movimenti)
      "limitations": [str, ...],  # limiti espliciti, mai vuoti
      "uncertainty": str,      # incertezza dichiarata ("" se n/d)
      "data": {...},           # risultato del modulo, gia' serializzato
    }

Regole forensi applicate qui (mai bypassate):

* triangolazione: il dato deve contenere ``uncertainty_km > 0`` ed e'
  sempre presentato come stima di zona con raggio di incertezza, mai
  come posizione esatta. L'allegato richiede ``provenance`` e
  ``case_ref``; il calcolo sottostante (``estimate_position``) richiede
  a sua volta ``authorized=True`` + ``case_ref`` + ``provenance`` e
  non viene richiamato da questo modulo: chi allega deve averlo gia'
  eseguito con il gate. Se ``case_ref`` dell'allegato differisce da
  ``meta["case_ref"]`` del caso, l'allegato viene rifiutato.
* movimenti: stessa regola di gate su ``provenance``/``case_ref``; i
  gap restano assenza di dati e le velocita' anomale restano anomalie
  dei dati, non fatti accertati.
* ogni allegato genera al massimo un Finding, di severita' ``info``/
  ``low``/``medium`` e mai ``critical``/``high`` da solo: i punteggi
  euristici dei nuovi moduli non devono gonfiare la valutazione
  complessiva. La triangolazione genera un Finding di kind ``limit``,
  quindi escluso da ``assess``.

Gli allegati vivono in ``case["attachments"]`` (dict) ovvero in
``CaseDocument.extra["attachments"]``: ``CaseDocument.to_dict`` li
espone come chiave top-level e ``from_dict`` li rimette in ``extra``,
quindi sopravvivono alla serializzazione JSON senza toccare lo schema
del documento. ``presentation.pdf.render`` li stampa in una sezione
dedicata; ``integration_sections`` li espone anche nel formato
``extra_sections`` gia' usato da ``scan_case``.
"""

from __future__ import annotations

import copy
from typing import Any, Iterable, Mapping, Sequence

from ..analysis.audit import AuditLog  # noqa: F401  (riesportato per i caller)
from ..analysis.graph import (
    EvidenceGraph,
    check_independent_sources,
    false_positive_guard,
    network_metrics,
)
from ..domain.cases import CaseDocument
from ..domain.findings import Finding, assess
from ..geospatial.movement import MovementSummary
from ..radio.triangulation import FUNDAMENTAL_LIMIT, PositionEstimate
from ..satellite.reports import SatelliteReport, validate_report
from ..threatintel.ioc import IOC  # noqa: F401  (tipo utile ai caller)
from ..timeline.engine import (
    TimelineEngine,
    TimelineEvent,
    analyze_temporal_conflicts,
)
from .forensic_case import all_findings

__all__ = [
    "ATTACHMENT_KINDS",
    "DEFAULT_LIMITATIONS",
    "GATED_KINDS",
    "attach",
    "attach_many",
    "attachments_of",
    "attachment_finding",
    "geospatial_attachment",
    "graph_attachment",
    "integration_sections",
    "movement_attachment",
    "normalize_attachment",
    "satellite_attachment",
    "summarize_attachment",
    "threatintel_attachment",
    "timeline_attachment",
    "triangulation_attachment",
]

ATTACHMENT_KINDS = (
    "geospatial",
    "satellite",
    "triangulation",
    "movement",
    "timeline",
    "graph",
    "threatintel",
)

GATED_KINDS = ("triangulation", "movement")

KIND_TITLES = {
    "geospatial": "Analisi geospaziale",
    "satellite": "Analisi satellitare / territorio",
    "triangulation": "Stima di posizione da celle radio (zona, non posizione esatta)",
    "movement": "Ricostruzione movimenti da record di posizione",
    "timeline": "Timeline degli eventi",
    "graph": "Grafo di evidenze",
    "threatintel": "Threat intelligence (IOC)",
}

DEFAULT_LIMITATIONS: dict[str, tuple[str, ...]] = {
    "geospatial": (
        "Coordinate e distanze dipendono dalla precisione dichiarata delle fonti; "
        "un punto non identifica da solo una persona o un'attivita'.",
        "I confini e i riferimenti territoriali sono quelli dei dataset dichiarati, "
        "non misure di verita' a terra.",
    ),
    "satellite": (
        "Risoluzione limitata: i dettagli al di sotto della dimensione del pixel "
        "non sono osservabili.",
        "La copertura nuvolosa puo' nascondere parte del territorio.",
        "Gli indici spettrali (es. NDVI) sono indicatori, non misure di verita' a terra.",
        "Il report descrive il territorio, non identifica persone.",
    ),
    "triangulation": (
        FUNDAMENTAL_LIMIT,
        "La stima e' un cerchio di incertezza attorno a un punto: il dispositivo "
        "potrebbe trovarsi ovunque in quella zona, mai esattamente nel punto indicato.",
        "Confidenza mai alta: con 1-2 torri e' bassa, con 3+ torri e' media.",
    ),
    "movement": (
        "Ricostruzione basata solo sui record forniti: i gap sono assenza di dati, "
        "non spostamenti ipotizzati; nessuna inferenza su abitudini, domicilio o identita'.",
        "Le velocita' anomale sono segnalate come anomalie dei dati (errori di misura "
        "o salti), non come fatti accertati.",
        "Le soste sono riportate come semplici intervalli in un punto, senza etichette "
        "su cosa quel punto sia.",
    ),
    "timeline": (
        "La vicinanza temporale tra eventi e' un raggruppamento descrittivo, non una "
        "prova di relazione causale.",
        "Timestamp discordanti tra fonti sono segnalati come conflitti, non risolti "
        "scegliendo una versione.",
    ),
    "graph": (
        "Due entita' NON sono collegate solo perche' compaiono nello stesso grafo: "
        "ogni arco richiede evidenza esplicita e forza dichiarata.",
        "Un grado alto significa molte evidenze collegate, non importanza o colpevolezza.",
        "Gli archi deboli o senza evidenza restano ipotesi, non collegamenti provati.",
    ),
    "threatintel": (
        "I punteggi sono euristiche documentali da confermare manualmente, non verdetti.",
        "Un IOC non attribuisce: raggruppa solo indicatori che condividono lo stesso "
        "dominio, IP, hash o URL.",
        "Un indicatore da solo non prova che un'infrastruttura sia malevola.",
    ),
}


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} obbligatorio e non vuoto")
    return value.strip()


def _as_data(data: Any) -> dict[str, Any]:
    if isinstance(data, Mapping):
        return {str(k): v for k, v in data.items()}
    to_dict = getattr(data, "to_dict", None)
    if callable(to_dict):
        converted = to_dict()
        if isinstance(converted, Mapping):
            return {str(k): v for k, v in converted.items()}
    raise ValueError("data deve essere un dict o un oggetto con to_dict()")


def normalize_attachment(
    kind: str,
    data: Any,
    *,
    source: str,
    title: str = "",
    limitations: Sequence[str] | None = None,
    uncertainty: str = "",
    provenance: str = "",
    case_ref: str = "",
) -> dict[str, Any]:
    """Valida e normalizza un allegato; solleva ValueError se incompleto.

    I limiti non possono mai essere vuoti (se non forniti si usano i
    default del kind). Per ``triangulation``/``movement`` sono
    obbligatori ``provenance`` e ``case_ref``; per ``triangulation``
    ``data`` deve contenere ``uncertainty_km > 0``.
    """
    if kind not in ATTACHMENT_KINDS:
        raise ValueError(f"kind allegato non valido: {kind!r}")
    payload = _as_data(data)
    src = _require_text(source, "source")
    if limitations is None:
        limits = list(DEFAULT_LIMITATIONS[kind])
    else:
        limits = [str(item).strip() for item in limitations]
        if not limits or any(not item for item in limits):
            raise ValueError("limitations non puo' essere vuoto")
    prov = str(provenance or "").strip()
    ref = str(case_ref or "").strip()
    if kind in GATED_KINDS:
        if not prov:
            raise ValueError(
                f"provenance obbligatoria per {kind}: fonte e base legittima dei dati"
            )
        if not ref:
            raise ValueError(f"case_ref obbligatorio per {kind}")
    if kind == "triangulation":
        radius = payload.get("uncertainty_km")
        if not isinstance(radius, (int, float)) or isinstance(radius, bool) or radius <= 0:
            raise ValueError(
                "triangolazione: data deve contenere uncertainty_km > 0 "
                "(stima di zona, mai posizione esatta)"
            )
        if not str(uncertainty or "").strip():
            raise ValueError(
                "triangolazione: uncertainty testuale obbligatoria "
                "(raggio di incertezza esplicito)"
            )
    return {
        "kind": kind,
        "title": title.strip() or KIND_TITLES[kind],
        "source": src,
        "provenance": prov,
        "case_ref": ref,
        "limitations": limits,
        "uncertainty": str(uncertainty or "").strip(),
        "data": payload,
    }


# ------------------------------------------------------------------ costruttori
def geospatial_attachment(
    data: Any, *, source: str, title: str = "", **kwargs: Any
) -> dict[str, Any]:
    """Allega un risultato geospaziale gia' calcolato (dict o to_dict())."""
    return normalize_attachment("geospatial", data, source=source, title=title, **kwargs)


def satellite_attachment(
    report: SatelliteReport | Mapping[str, Any],
    *,
    source: str,
    title: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """Allega un SatelliteReport (validato: titolo, area, immagini, limiti)."""
    problems = validate_report(report)
    if problems:
        raise ValueError("report satellitare non valido: " + "; ".join(problems))
    data = report.to_dict() if isinstance(report, SatelliteReport) else dict(report)
    return normalize_attachment("satellite", data, source=source, title=title, **kwargs)


def triangulation_attachment(
    estimate: PositionEstimate,
    *,
    source: str,
    provenance: str,
    case_ref: str,
    title: str = "",
) -> dict[str, Any]:
    """Allega una PositionEstimate gia' calcolata con il gate autorizzato.

    Non esegue alcuna stima qui: ``estimate`` deve arrivare da
    ``radio.triangulation.estimate_position`` chiamato con
    ``authorized=True``, ``case_ref`` e ``provenance``.
    """
    if not isinstance(estimate, PositionEstimate):
        raise ValueError("estimate deve essere una PositionEstimate")
    uncertainty = (
        f"±{estimate.uncertainty_km} km attorno a "
        f"({estimate.latitude:.5f}, {estimate.longitude:.5f}) — "
        "cerchio di incertezza, MAI posizione esatta"
    )
    limits = list(DEFAULT_LIMITATIONS["triangulation"]) + [
        w for w in estimate.warnings if w not in DEFAULT_LIMITATIONS["triangulation"]
    ]
    return normalize_attachment(
        "triangulation",
        estimate.to_dict(),
        source=source,
        title=title,
        limitations=limits,
        uncertainty=uncertainty,
        provenance=provenance,
        case_ref=case_ref,
    )


def movement_attachment(
    summary: MovementSummary,
    *,
    source: str,
    provenance: str,
    case_ref: str,
    title: str = "",
    records: Any = None,
) -> dict[str, Any]:
    """Allega un MovementSummary gia' calcolato con il gate autorizzato.

    ``records`` (opzionale) è la lista di PositionRecord o di dict che
    ha generato il summary: viene salvata in ``data["records"]`` e
    usata dal PDF per disegnare la mappa dei movimenti con cerchi di
    incertezza e colori di affidabilità.
    """
    if not isinstance(summary, MovementSummary):
        raise ValueError("summary deve essere un MovementSummary")
    uncertainty = (
        f"{summary.anomalous_legs} tratto/i con velocita' anomala; "
        f"{len(summary.gaps)} gap (assenza di dati, mai colmati)"
    )
    limits = list(DEFAULT_LIMITATIONS["movement"]) + [
        w for w in summary.warnings if w not in DEFAULT_LIMITATIONS["movement"]
    ]
    data = summary.to_dict()
    if records is not None:
        serialized: list[dict[str, Any]] = []
        for record in records:
            if hasattr(record, "to_dict"):
                serialized.append(dict(record.to_dict()))
            elif isinstance(record, Mapping):
                serialized.append(dict(record))
            else:
                raise ValueError("record di posizione non valido per l'allegato")
        data["records"] = serialized
    return normalize_attachment(
        "movement",
        data,
        source=source,
        title=title,
        limitations=limits,
        uncertainty=uncertainty,
        provenance=provenance,
        case_ref=case_ref,
    )


def timeline_attachment(
    timeline: TimelineEngine | Sequence[TimelineEvent] | Mapping[str, Any],
    *,
    source: str,
    title: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """Allega una timeline: TimelineEngine, lista di eventi, o dict gia' pronto."""
    if isinstance(timeline, TimelineEngine):
        data: dict[str, Any] = timeline.to_dict()
    elif isinstance(timeline, (list, tuple)):
        events = list(timeline)
        if not events or any(not isinstance(e, TimelineEvent) for e in events):
            raise ValueError("timeline deve contenere TimelineEvent")
        ordered = sorted(events, key=lambda e: e.timestamp)
        data = {
            "event_count": len(ordered),
            "events": [e.to_dict() for e in ordered],
            "conflicts": analyze_temporal_conflicts(ordered),
        }
    else:
        data = _as_data(timeline)
        if "events" not in data and "event_count" not in data:
            raise ValueError("timeline dict senza 'events'/'event_count'")
    return normalize_attachment("timeline", data, source=source, title=title, **kwargs)


def graph_attachment(
    graph: EvidenceGraph | Mapping[str, Any],
    *,
    source: str,
    title: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """Allega un grafo di evidenze con metriche prudenti e false-positive guard."""
    if isinstance(graph, EvidenceGraph):
        data: dict[str, Any] = graph.to_dict()
        data["metrics"] = network_metrics(graph)
        data["false_positive_guard"] = false_positive_guard(graph)
        data["independent_sources"] = check_independent_sources(graph)
    else:
        data = _as_data(graph)
        if "nodes" not in data or "edges" not in data:
            raise ValueError("grafo dict senza 'nodes'/'edges'")
    return normalize_attachment("graph", data, source=source, title=title, **kwargs)


def threatintel_attachment(
    analyses: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    source: str,
    title: str = "",
    **kwargs: Any,
) -> dict[str, Any]:
    """Allega analisi IOC (lista di dict da analyze_ioc/analyze_iocs) o un
    report da generate_fraud_report (dict con 'indicators')."""
    if isinstance(analyses, Mapping):
        data = _as_data(analyses)
        items = data.get("indicators") or data.get("analyses") or []
        if not isinstance(items, list) or not items:
            raise ValueError("report threat intel senza indicatori")
        scores = [int(i.get("score", 0) or 0) for i in items if isinstance(i, Mapping)]
        data = dict(data, analyses=list(items), max_score=max(scores or [0]))
    else:
        items = [dict(i) for i in analyses]
        if not items:
            raise ValueError("servono almeno un'analisi IOC")
        for item in items:
            if "ioc" not in item and "value" not in item:
                raise ValueError("analisi IOC senza 'ioc'/'value'")
        scores = [int(i.get("score", 0) or 0) for i in items]
        data = {
            "analyses": items,
            "indicator_count": len(items),
            "max_score": max(scores),
            "level": (
                "high" if max(scores) >= 50 else ("medium" if max(scores) >= 20 else "low")
            ),
            "disclaimer": "Indicatori documentali da verificare; non un verdetto.",
        }
    return normalize_attachment("threatintel", data, source=source, title=title, **kwargs)


# ------------------------------------------------------------------ finding per allegato
def attachment_finding(attachment: Mapping[str, Any], lang: str = "it") -> Finding:
    """Un Finding per allegato (severita' contenuta, mai critical/high).

    La triangolazione e' kind ``limit`` (esclusa da assess); gli altri
    sono ``interpretation``/``fact`` a confidenza bassa o media.
    """
    kind = attachment["kind"]
    data = attachment.get("data") or {}
    title = str(attachment.get("title") or KIND_TITLES[kind])
    if kind == "triangulation":
        return Finding(
            "TRI_ESTIMATE", "info", "low", "limit", "geospatial",
            str(attachment.get("source") or ""),
            {
                "uncertainty_km": data.get("uncertainty_km", "n/d"),
                "towers": data.get("towers_used", "n/d"),
                "confidence": data.get("confidence", "n/d"),
            },
            title=title,
            detail=str(attachment.get("uncertainty") or ""),
        )
    if kind == "movement":
        return Finding(
            "MOV_SUMMARY", "info", "medium", "interpretation", "geospatial",
            str(attachment.get("source") or ""),
            {
                "records": data.get("record_count", "n/d"),
                "distance_km": data.get("total_distance_km", "n/d"),
                "anomalous_legs": data.get("anomalous_legs", "n/d"),
                "gaps": len(data.get("gaps") or []),
            },
            title=title,
            detail=str(attachment.get("uncertainty") or ""),
        )
    if kind == "timeline":
        return Finding(
            "TIMELINE_ATTACHMENT", "info", "medium", "fact", "timeline",
            str(attachment.get("source") or ""),
            {
                "events": data.get("event_count", len(data.get("events") or [])),
                "conflicts": len(data.get("conflicts") or []),
            },
            title=title,
            detail="",
        )
    if kind == "graph":
        metrics = data.get("metrics") or {}
        return Finding(
            "GRAPH_EVIDENCE", "info", "low", "interpretation", "graph",
            str(attachment.get("source") or ""),
            {
                "nodes": metrics.get("node_count", len(data.get("nodes") or [])),
                "edges": metrics.get("edge_count", len(data.get("edges") or [])),
            },
            title=title,
            detail="",
        )
    if kind == "satellite":
        return Finding(
            "SAT_REPORT", "info", "medium", "fact", "satellite",
            str(attachment.get("source") or ""),
            {
                "area": data.get("area", "n/d"),
                "images": len(data.get("images") or []),
                "findings": len(data.get("findings") or []),
            },
            title=title,
            detail="",
        )
    if kind == "threatintel":
        max_score = int(data.get("max_score", 0) or 0)
        return Finding(
            "IOC_ANALYSIS",
            "medium" if max_score >= 50 else "low",
            "low",
            "interpretation",
            "threatintel",
            str(attachment.get("source") or ""),
            {
                "indicators": data.get(
                    "indicator_count", len(data.get("analyses") or [])
                ),
                "max_score": max_score,
            },
            title=title,
            detail="",
        )
    # geospatial
    return Finding(
        "GEO_ATTACHMENT", "info", "medium", "fact", "geospatial",
        str(attachment.get("source") or ""),
        {"title": title},
        title=title,
        detail="",
    )


# ------------------------------------------------------------------ allega al caso
def attachments_of(case: Mapping[str, Any] | CaseDocument) -> list[dict[str, Any]]:
    """Allegati di un caso dict o CaseDocument (copia, mai l'originale)."""
    if isinstance(case, CaseDocument):
        raw = case.extra.get("attachments") or []
    else:
        raw = case.get("attachments") or []
    return [copy.deepcopy(a) for a in raw if isinstance(a, Mapping)]


def _check_case_ref(case_dict: dict[str, Any], attachment: Mapping[str, Any]) -> None:
    ref = str(attachment.get("case_ref") or "").strip()
    if not ref:
        return
    meta_ref = str((case_dict.get("meta") or {}).get("case_ref") or "").strip()
    if meta_ref and ref != meta_ref:
        raise ValueError(
            f"case_ref allegato ({ref!r}) diverso da meta.case_ref ({meta_ref!r}): "
            "allegato rifiutato (possibile contaminazione tra casi)"
        )


def _attach_to_dict(
    case: Mapping[str, Any],
    attachment: Mapping[str, Any],
    *,
    lang: str = "it",
    add_finding: bool = True,
) -> dict[str, Any]:
    if not isinstance(attachment, Mapping) or attachment.get("kind") not in ATTACHMENT_KINDS:
        raise ValueError("allegato non normalizzato: usare i costruttori di questo modulo")
    if not attachment.get("limitations"):
        raise ValueError("allegato senza limitations esplicite")
    out = copy.deepcopy(dict(case))
    _check_case_ref(out, attachment)
    existing = [a for a in (out.get("attachments") or []) if isinstance(a, Mapping)]
    existing.append(copy.deepcopy(dict(attachment)))
    out["attachments"] = existing
    sources = list(out.get("sources_used") or [])
    src = str(attachment.get("source") or "")
    if src and src not in sources:
        sources.append(src)
    out["sources_used"] = sources
    if add_finding:
        findings = [Finding.from_dict(f) for f in out.get("findings", [])]
        merged = [Finding(**{**f.to_dict(), "id": ""}) for f in findings]
        merged.append(attachment_finding(attachment, lang))
        numbered = [
            Finding(**{**f.to_dict(), "id": f"F{i:02d}"})
            for i, f in enumerate(merged, 1)
        ]
        out["findings"] = [f.to_dict() for f in numbered]
        level, score = assess(all_findings(out))
        out["assessment"] = {"level": level, "score": score}
    return out


def attach(
    case: Mapping[str, Any] | CaseDocument,
    attachment: Mapping[str, Any],
    *,
    lang: str = "it",
    add_finding: bool = True,
) -> Mapping[str, Any] | CaseDocument:
    """Allega un risultato a un caso (dict o CaseDocument), stesso tipo in uscita.

    Non muta l'input. Aggiunge la fonte a ``sources_used`` e, se
    ``add_finding``, un Finding e ricalcola ``assessment``.
    """
    if isinstance(case, CaseDocument):
        updated = _attach_to_dict(case.to_dict(), attachment, lang=lang, add_finding=add_finding)
        return CaseDocument.from_dict(updated)
    return _attach_to_dict(case, attachment, lang=lang, add_finding=add_finding)


def attach_many(
    case: Mapping[str, Any] | CaseDocument,
    attachments: Iterable[Mapping[str, Any]],
    *,
    lang: str = "it",
    add_finding: bool = True,
) -> Mapping[str, Any] | CaseDocument:
    """Allega piu' risultati in sequenza (stesso tipo in uscita)."""
    current: Mapping[str, Any] | CaseDocument = case
    for attachment in attachments:
        current = attach(current, attachment, lang=lang, add_finding=add_finding)
    return current


# ------------------------------------------------------------------ riepilogo per il PDF
def _fmt_value(value: Any) -> str:
    if isinstance(value, bool):
        return "sì" if value else "no"
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".")
    if isinstance(value, (list, tuple)):
        return "; ".join(_fmt_value(v) for v in value[:5]) + (
            " …" if len(value) > 5 else ""
        )
    if isinstance(value, Mapping):
        return "; ".join(f"{k}: {_fmt_value(v)}" for k, v in list(value.items())[:4])
    return str(value)


def summarize_attachment(
    attachment: Mapping[str, Any], lang: str = "it"
) -> list[tuple[str, str]]:
    """Righe (etichetta, valore) per la sezione PDF dell'allegato."""
    it = lang == "it"
    data = attachment.get("data") or {}
    kind = attachment["kind"]
    rows: list[tuple[str, str]] = [
        (("Tipo" if it else "Type"), KIND_TITLES.get(kind, kind)),
        (("Fonte" if it else "Source"), str(attachment.get("source") or "n/d")),
    ]
    if attachment.get("provenance"):
        rows.append((("Provenienza" if it else "Provenance"), str(attachment["provenance"])))
    if attachment.get("case_ref"):
        rows.append((("Rif. caso" if it else "Case ref"), str(attachment["case_ref"])))
    if attachment.get("uncertainty"):
        rows.append(
            (("Incertezza" if it else "Uncertainty"), str(attachment["uncertainty"]))
        )
    if kind == "triangulation":
        rows += [
            (("Metodo" if it else "Method"), _fmt_value(data.get("method"))),
            (("Torri usate" if it else "Towers used"), _fmt_value(data.get("towers_used"))),
            (("Confidenza" if it else "Confidence"), _fmt_value(data.get("confidence"))),
            (("Raggio incertezza (km)" if it else "Uncertainty radius (km)"),
             _fmt_value(data.get("uncertainty_km"))),
        ]
    elif kind == "movement":
        rows += [
            (("Record" if it else "Records"), _fmt_value(data.get("record_count"))),
            (("Distanza totale (km)" if it else "Total distance (km)"),
             _fmt_value(data.get("total_distance_km"))),
            (("Soste" if it else "Stops"), _fmt_value(len(data.get("stops") or []))),
            (("Gap" if it else "Gaps"), _fmt_value(len(data.get("gaps") or []))),
            (("Tratti anomali" if it else "Anomalous legs"),
             _fmt_value(data.get("anomalous_legs"))),
        ]
        if data.get("mean_reliability") is not None:
            label = data.get("reliability_label") or ""
            rows.append(
                (
                    ("Affidabilità media" if it else "Mean reliability"),
                    f"{_fmt_value(data.get('mean_reliability'))} ({label})",
                )
            )
        if data.get("min_reliability") is not None:
            rows.append(
                (
                    ("Affidabilità minima" if it else "Min reliability"),
                    _fmt_value(data.get("min_reliability")),
                )
            )
    elif kind == "timeline":
        rows += [
            (("Eventi" if it else "Events"),
             _fmt_value(data.get("event_count", len(data.get("events") or [])))),
            (("Conflitti temporali" if it else "Temporal conflicts"),
             _fmt_value(len(data.get("conflicts") or []))),
        ]
        for event in (data.get("events") or [])[:6]:
            if isinstance(event, Mapping):
                rows.append(
                    (str(event.get("timestamp", ""))[:16],
                     f"{event.get('title', '')} ({event.get('source') or 'n/d'})")
                )
    elif kind == "graph":
        metrics = data.get("metrics") or {}
        rows += [
            (("Nodi" if it else "Nodes"),
             _fmt_value(metrics.get("node_count", len(data.get("nodes") or [])))),
            (("Archi" if it else "Edges"),
             _fmt_value(metrics.get("edge_count", len(data.get("edges") or [])))),
            (("Densità" if it else "Density"), _fmt_value(metrics.get("density"))),
        ]
        guard = data.get("false_positive_guard") or {}
        if guard.get("removed_count"):
            rows.append(
                (("Archi scartati (falsi positivi)" if it else "Discarded edges (false positives)"),
                 _fmt_value(guard.get("removed_count")))
            )
    elif kind == "satellite":
        rows += [
            (("Area" if it else "Area"), _fmt_value(data.get("area"))),
            (("Immagini" if it else "Images"), _fmt_value(len(data.get("images") or []))),
        ]
        for image in (data.get("images") or [])[:4]:
            if isinstance(image, Mapping):
                rows.append(
                    (str(image.get("name", "")),
                     f"{image.get('date', '')} — {image.get('source') or 'n/d'}")
                )
        for finding in (data.get("findings") or [])[:4]:
            rows.append((("Osservazione" if it else "Observation"), str(finding)))
    elif kind == "threatintel":
        rows += [
            (("Indicatori" if it else "Indicators"),
             _fmt_value(data.get("indicator_count", len(data.get("analyses") or [])))),
            (("Punteggio max (euristico)" if it else "Max score (heuristic)"),
             _fmt_value(data.get("max_score"))),
        ]
        for item in (data.get("analyses") or [])[:5]:
            if isinstance(item, Mapping):
                ioc = item.get("ioc") or {}
                rows.append(
                    (_fmt_value(ioc.get("value") if isinstance(ioc, Mapping) else item.get("value")),
                     f"{ioc.get('kind') if isinstance(ioc, Mapping) else ''} — "
                     f"score {item.get('score', 'n/d')}")
                )
    else:  # geospatial: mostra le chiavi principali del dato
        for key, value in list(data.items())[:8]:
            if key in ("note", "warnings"):
                continue
            rows.append((str(key), _fmt_value(value)))
    return rows


def integration_sections(case: Mapping[str, Any] | CaseDocument, lang: str = "it") -> list[dict]:
    """Allegati nel formato ``extra_sections`` (titolo/cols/rows/note).

    Compatibile con il renderer esistente di ``extra_sections`` in
    ``presentation.pdf`` e con ``scan_case.extra_sections``.
    """
    it = lang == "it"
    sections: list[dict] = []
    for att in attachments_of(case):
        rows = [[label, value] for label, value in summarize_attachment(att, lang)]
        sections.append(
            {
                "title": str(att.get("title") or KIND_TITLES.get(att["kind"], "")),
                "cols": [("Campo" if it else "Field"), ("Valore" if it else "Value")],
                "rows": rows,
                "note": ("Limiti: " if it else "Limits: ")
                + " | ".join(att.get("limitations") or []),
            }
        )
    return sections
