"""PDF forense curato per un singolo target, da report dict offline (v0.16.0).

``render_forensic_pdf(report, path, case_ref="", analyst="")`` produce un
rapporto PDF in italiano partendo solo dal dict di una scansione gia'
eseguita: nessuna rete, nessuna nuova raccolta, nessun file riaperto
(gli hash del bundle prove sono quelli dichiarati nel report).

Struttura: copertina con esito, sintesi esecutiva con breakdown del
verdetto (ragioni, segnali con punti, controlli puliti, copertura),
timeline dalle evidenze datate, finding, superficie/contatti,
fonti/errori/copertura, evidenze e hash (inclusa l'impronta SHA-256 del
report sorgente in JSON canonico), limiti e metodo. Footer con caso e
numerazione "Pagina N di M" su ogni pagina.

reportlab e' una dipendenza opzionale: viene importato solo dentro la
funzione e, se assente, l'errore e' un ``RuntimeError`` in italiano con
il rimedio. Tutto il testo proveniente dal report viene escapato prima
di entrare nei Paragraph reportlab: un target o un dettaglio con
``<``, ``&`` o markup non puo' rompere (o iniettare) il documento.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from xml.sax.saxutils import escape  # nosec B406 - solo escaping, nessun parsing XML

from ..analysis.timeline_extract import extract_timeline
from ..analysis.watch import snapshot_state

__all__ = ["ForensicPdfError", "render_forensic_pdf"]


class ForensicPdfError(RuntimeError):
    """PDF forense non generabile (es. reportlab assente)."""


_VERDICT_COLORS = {
    "ALTO RISCHIO": "#b91c1c",
    "SOSPETTO": "#c2410c",
    "DA VERIFICARE": "#a16207",
    "PULITO": "#15803d",
}
_SEVERITY_IT = {
    "critical": "critica",
    "critica": "critica",
    "high": "alta",
    "alta": "alta",
    "medium": "media",
    "media": "media",
    "low": "bassa",
    "bassa": "bassa",
    "info": "info",
}
_SEVERITY_RANK = {"critica": 0, "alta": 1, "media": 2, "bassa": 3, "info": 4}
# Punteggiatura WinAnsi supportata dai font standard reportlab (Helvetica).
_WINANSI_EXTRA = set("—–‘’“”•…€")
_CHAR_MAP = {
    "→": "->",
    "←": "<-",
    "✓": "ok",
    "✔": "ok",
    "✗": "x",
    "✘": "x",
    "⚠": "!",
    "\u00a0": " ",
}
_MAX_FINDINGS = 120
_MAX_TIMELINE = 80
_MAX_HASHES = 60
_MAX_LIST_ITEMS = 30


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _text(value: Any, default: str = "") -> str:
    if value in (None, "", [], {}):
        return default
    return str(value)


def _sanitize(value: Any, *, limit: int | None = None) -> str:
    """Testo sicuro per i font standard PDF, con troncamento dichiarato."""
    text = _text(value)
    for source, replacement in _CHAR_MAP.items():
        text = text.replace(source, replacement)
    text = "".join(
        char if (ord(char) <= 255 or char in _WINANSI_EXTRA) else "?"
        for char in text
    )
    if limit is not None and len(text) > limit:
        text = (
            text[:limit].rstrip()
            + " … [troncato nel PDF: valore completo nel report JSON]"
        )
    return text


def _fmt(value: Any, default: str = "n/d") -> str:
    return _sanitize(value) if _text(value) else default


def _collect_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(items: Any, section: str) -> None:
        for item in _values(items):
            if not isinstance(item, Mapping):
                continue
            code = _text(item.get("code") or item.get("codice") or item.get("id"), "?")
            detail = _text(
                item.get("detail")
                or item.get("dettaglio")
                or item.get("description")
                or item.get("title")
                or item.get("titolo")
            )
            key = (code, detail)
            if key in seen:
                continue
            seen.add(key)
            severity = _SEVERITY_IT.get(
                _text(item.get("severity") or item.get("severita")).lower(), "n/d"
            )
            found.append(
                {
                    "codice": code,
                    "severita": severity,
                    "confidenza": _text(
                        item.get("confidence") or item.get("confidenza"), "n/d"
                    ),
                    "dettaglio": detail,
                    "fonte": _text(
                        item.get("source")
                        or item.get("fonte")
                        or item.get("basis")
                        or item.get("area")
                        or item.get("kind"),
                        section,
                    ),
                    "sezione": section,
                }
            )

    add(report.get("findings"), "findings")
    add(report.get("site_findings"), "site_findings")
    for section in (
        "email_forensics",
        "document_forensics",
        "crypto_heuristic",
        "external_tools",
    ):
        add(_mapping(report.get(section)).get("findings"), section)
    found.sort(
        key=lambda f: (_SEVERITY_RANK.get(f["severita"], 5), f["codice"])
    )
    return found


def _collect_timeline(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(item: Mapping[str, Any]) -> None:
        date = _text(item.get("date") or item.get("data"))
        label = _text(item.get("label") or item.get("title") or item.get("evento"))
        if not date or not label:
            return
        source = _text(item.get("source") or item.get("fonte"))
        key = (date, label, source)
        if key in seen:
            return
        seen.add(key)
        detail = _text(item.get("detail") or item.get("dettaglio"))
        events.append(
            {
                "data": date,
                "evento": label + (f" — {detail}" if detail else ""),
                "fonte": source or "n/d",
                "confidenza": _text(
                    item.get("date_confidence") or item.get("confidenza"), "n/d"
                ),
            }
        )

    for item in _values(report.get("timeline")):
        if isinstance(item, Mapping):
            add(item)
    try:
        for item in extract_timeline(report):
            add(item)
    except Exception:
        # La timeline e' un extra: un report malformato non deve
        # impedire il PDF; la sezione dichiarera' l'assenza di eventi.
        pass
    events.sort(key=lambda e: e["data"])
    return events


def _collect_hashes(report: Mapping[str, Any]) -> list[tuple[str, str]]:
    hashes: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(label: str, value: Any) -> None:
        text = _text(value).strip()
        if len(text) < 32 or not all(c in "0123456789abcdefABCDEF" for c in text):
            return
        key = (label, text.lower())
        if key not in seen and len(hashes) < _MAX_HASHES:
            seen.add(key)
            hashes.append((label, text.lower()))

    def walk(node: Any, path: str, depth: int) -> None:
        if depth > 5 or len(hashes) >= _MAX_HASHES:
            return
        if isinstance(node, Mapping):
            for key, value in node.items():
                name = str(key)
                child = f"{path}.{name}" if path else name
                if name == "sha256" or name.endswith("_sha256"):
                    # I file del bundle hanno la loro tabella dedicata.
                    if not child.startswith("evidence_bundle.files"):
                        add(child, value)
                walk(value, child, depth + 1)
        elif isinstance(node, list):
            for index, item in enumerate(node[:100]):
                walk(item, f"{path}[{index}]", depth + 1)

    walk(report, "", 0)
    return hashes


def _report_sha256(report: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        dict(report), ensure_ascii=False, sort_keys=True, default=str
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def render_forensic_pdf(
    report: Mapping[str, Any],
    path: str | Path,
    case_ref: str = "",
    analyst: str = "",
) -> Path:
    """Genera il PDF forense di un singolo target dal report dict.

    Restituisce il ``Path`` del file scritto (scrittura atomica: file
    temporaneo nella stessa cartella + sostituzione). Solleva
    :class:`ForensicPdfError` in italiano se reportlab non e' installato
    e ``ValueError`` in italiano se ``report``/``path`` non sono validi.
    """
    if not isinstance(report, Mapping):
        raise ValueError(
            "report non valido: atteso un dict di scansione (report JSON già raccolto)"
        )
    destination = Path(path).expanduser()
    if destination.is_dir():
        raise ValueError(f"percorso PDF non valido: {destination} è una cartella")
    try:
        import reportlab  # noqa: F401 - presenza verificata prima dei sottomoduli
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
        raise ForensicPdfError(
            "reportlab non è installato: impossibile generare il PDF forense. "
            "Installalo con: pip install reportlab "
            "(oppure: pip install 'osintr[pdf]')"
        ) from exc

    meta = _mapping(report.get("meta"))
    target = _text(
        report.get("target_normalized") or report.get("target") or meta.get("target"),
        "target non dichiarato",
    )
    target_type = _text(report.get("type") or meta.get("type"), "n/d")
    scanned_at = _text(report.get("scanned_at"), "n/d")
    case_ref = _text(case_ref or report.get("case_ref") or meta.get("case_ref"))
    analyst = _text(analyst or report.get("analyst") or meta.get("analyst"))
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    verdict = _mapping(report.get("verdict"))
    verdict_label = _text(verdict.get("verdict"), "NON DISPONIBILE")
    score = verdict.get("score")
    reasons = [_text(r) for r in _values(verdict.get("reasons")) if _text(r)]
    signals = [s for s in _values(verdict.get("signals")) if isinstance(s, Mapping)]
    breakdown = _mapping(verdict.get("score_breakdown"))
    trust_signals = [
        s for s in _values(breakdown.get("segnali_fiducia")) if isinstance(s, Mapping)
    ]
    clean_checks = [_text(c) for c in _values(verdict.get("clean_checks")) if _text(c)]
    coverage = _mapping(verdict.get("coverage"))
    findings = _collect_findings(report)
    timeline = _collect_timeline(report)
    hashes = _collect_hashes(report)
    bundle = _mapping(report.get("evidence_bundle"))
    try:
        state = snapshot_state(report)
    except Exception:
        state = {}

    navy = colors.HexColor("#0f172a")
    blue = colors.HexColor("#2563eb")
    grey = colors.HexColor("#64748b")
    head_bg = colors.HexColor("#e2e8f0")
    line = colors.HexColor("#cbd5e1")
    width = 170 * mm

    base = dict(
        fontName="Helvetica", fontSize=9.2, leading=12.6,
        textColor=navy, alignment=TA_LEFT,
    )
    styles = {
        "body": ParagraphStyle("body", **base),
        "small": ParagraphStyle(
            "small", **{**base, "fontSize": 7.8, "leading": 10.2, "textColor": grey}
        ),
        "cell": ParagraphStyle("cell", **{**base, "fontSize": 8.2, "leading": 10.6}),
        "cellb": ParagraphStyle(
            "cellb",
            **{**base, "fontName": "Helvetica-Bold", "fontSize": 8.2, "leading": 10.6},
        ),
        "mono": ParagraphStyle(
            "mono",
            **{
                **base,
                "fontName": "Courier",
                "fontSize": 6.4,
                "leading": 7.8,
                "wordWrap": "CJK",
            },
        ),
        "h1": ParagraphStyle(
            "h1",
            **{
                **base,
                "fontName": "Helvetica-Bold",
                "fontSize": 14,
                "leading": 18,
                "spaceBefore": 14,
                "spaceAfter": 7,
                "keepWithNext": 1,
            },
        ),
        "h2": ParagraphStyle(
            "h2",
            **{
                **base,
                "fontName": "Helvetica-Bold",
                "fontSize": 10.5,
                "leading": 14,
                "textColor": blue,
                "spaceBefore": 9,
                "spaceAfter": 4,
                "keepWithNext": 1,
            },
        ),
        "title": ParagraphStyle(
            "title", **{**base, "fontName": "Helvetica-Bold", "fontSize": 20, "leading": 25}
        ),
        "subtitle": ParagraphStyle(
            "subtitle", **{**base, "fontSize": 11, "leading": 15, "textColor": grey}
        ),
        "bullet": ParagraphStyle(
            "bullet", **{**base, "leftIndent": 12, "bulletIndent": 2, "spaceAfter": 2}
        ),
        "banner_label": ParagraphStyle(
            "banner_label",
            **{**base, "fontSize": 8, "leading": 10, "textColor": colors.white},
        ),
        "banner_verdict": ParagraphStyle(
            "banner_verdict",
            **{
                **base,
                "fontName": "Helvetica-Bold",
                "fontSize": 20,
                "leading": 24,
                "textColor": colors.white,
            },
        ),
        "banner_text": ParagraphStyle(
            "banner_text",
            **{**base, "fontSize": 9, "leading": 12, "textColor": colors.white},
        ),
    }

    def para(value: Any, style: str = "body", *, limit: int | None = None) -> Paragraph:
        return Paragraph(escape(_sanitize(value, limit=limit)), styles[style])

    def table(rows: list[list[Any]], widths: list[float], *, header: bool = True) -> Table:
        tbl = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        style_cmds: list[tuple[Any, ...]] = [
            ("GRID", (0, 0), (-1, -1), 0.4, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ]
        if header:
            style_cmds.append(("BACKGROUND", (0, 0), (-1, 0), head_bg))
        for row_index in range(1 if header else 0, len(rows)):
            if row_index % 2 == 0:
                style_cmds.append(
                    ("BACKGROUND", (0, row_index), (-1, row_index),
                     colors.HexColor("#f8fafc"))
                )
        tbl.setStyle(TableStyle(style_cmds))
        return tbl

    def header_row(labels: list[str]) -> list[Paragraph]:
        return [para(label, "cellb") for label in labels]

    def box(title: str, text: str, bg: str = "#fff7e6", border: str = "#f59e0b") -> Table:
        tbl = Table(
            [[para(title, "cellb")], [para(text, "cell")]], colWidths=[width]
        )
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
                    ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(border)),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        return tbl

    story: list[Any] = []
    section = [0]

    def h1(title: str) -> None:
        section[0] += 1
        story.append(para(f"{section[0]}. {title}", "h1"))

    def h2(title: str) -> None:
        story.append(para(title, "h2"))

    # ---------------------------------------------------------------- cover
    story.append(para("RAPPORTO FORENSE — SINGOLO TARGET", "title"))
    story.append(Spacer(1, 3))
    story.append(para(f"Valutazione di {target} dai dati già raccolti nel report", "subtitle"))
    story.append(Spacer(1, 10))
    banner_color = _VERDICT_COLORS.get(verdict_label.upper(), "#64748b")
    banner = Table(
        [
            [para("ESITO SINTETICO", "banner_label")],
            [para(verdict_label, "banner_verdict")],
            [
                para(
                    f"Punteggio euristico: {_fmt(score)}. Giudizio tecnico "
                    "preliminare dai dati del report: non è una sentenza né "
                    "un'attribuzione di responsabilità.",
                    "banner_text",
                )
            ],
        ],
        colWidths=[width],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(banner_color)),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, 0), 9),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
                ("TOPPADDING", (0, 1), (-1, -1), 3),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 8))
    cover_rows = [
        [para("Target", "cellb"), para(target, "cell")],
        [para("Tipo", "cellb"), para(target_type, "cell")],
        [para("Data scansione (report)", "cellb"), para(scanned_at, "cell")],
        [para("Data generazione PDF (UTC)", "cellb"), para(generated_at, "cell")],
        [para("Riferimento caso", "cellb"), para(case_ref or "non dichiarato", "cell")],
        [para("Analista", "cellb"), para(analyst or "non dichiarato", "cell")],
        [
            para("Copertura fonti", "cellb"),
            para(
                (
                    f"{coverage.get('ok', 'n/d')} ok su {coverage.get('total', 'n/d')} "
                    f"(errori {coverage.get('error', 'n/d')}, "
                    f"saltate {coverage.get('skipped', 'n/d')})"
                )
                if coverage
                else "non dichiarata nel report",
                "cell",
            ),
        ],
    ]
    story.append(table(cover_rows, [52 * mm, 118 * mm], header=False))
    story.append(Spacer(1, 8))
    story.append(
        box(
            "Documento riservato — uso e limiti in breve",
            "Rapporto generato offline dal solo report di scansione indicato in "
            "copertina: nessuna nuova raccolta dati è stata eseguita per questo PDF. "
            "Le conclusioni valgono alla data della scansione, dipendono dalla "
            "copertura delle fonti dichiarata nella sezione dedicata e vanno "
            "riviste da un analista prima di qualsiasi uso formale o giudiziario.",
        )
    )
    story.append(Spacer(1, 8))
    h2("Indice")
    for entry in (
        "1. Sintesi esecutiva e breakdown del verdetto",
        "2. Timeline (solo date da evidenze)",
        "3. Finding",
        "4. Superficie e contatti osservati",
        "5. Fonti, errori e copertura",
        "6. Evidenze e hash",
        "7. Limiti e metodo",
    ):
        story.append(Paragraph(escape(entry), styles["bullet"], bulletText="•"))
    story.append(PageBreak())

    # ------------------------------------------------------- 1. executive
    h1("Sintesi esecutiva e breakdown del verdetto")
    if verdict:
        story.append(
            para(
                f"Verdetto tecnico: {verdict_label} (punteggio {_fmt(score)}). "
                + (
                    "Dati insufficienti per un giudizio netto: vedi ragioni e copertura."
                    if verdict.get("insufficient_data")
                    else "Il punteggio è euristico e deriva dai segnali elencati sotto."
                )
            )
        )
    else:
        story.append(
            para(
                "Verdetto non presente nel report sorgente: questo PDF non lo "
                "ricalcola e non inventa un giudizio. Finding, fonti ed evidenze "
                "sono riportati così come registrati."
            )
        )
    h2("Ragioni del verdetto")
    if reasons:
        for reason in reasons:
            story.append(
                Paragraph(
                    escape(_sanitize(reason, limit=2000)),
                    styles["bullet"],
                    bulletText="•",
                )
            )
    else:
        story.append(para("Nessuna ragione registrata nel report."))
    h2("Segnali e punti (breakdown)")
    signal_rows = [header_row(["Tipo", "Codice", "Punti", "Dettaglio"])]
    for signal in signals:
        signal_rows.append(
            [
                para("rischio", "cell"),
                para(signal.get("code") or "?", "cell"),
                para(signal.get("points"), "cell"),
                para(signal.get("detail") or signal.get("reason") or "", "cell", limit=1200),
            ]
        )
    for signal in trust_signals:
        signal_rows.append(
            [
                para("fiducia", "cell"),
                para(signal.get("code") or "?", "cell"),
                para(signal.get("points"), "cell"),
                para(signal.get("detail") or signal.get("reason") or "", "cell", limit=1200),
            ]
        )
    if len(signal_rows) > 1:
        story.append(table(signal_rows, [20 * mm, 38 * mm, 16 * mm, 96 * mm]))
    else:
        story.append(para("Nessun segnale con punti registrato nel breakdown."))
    if breakdown:
        story.append(Spacer(1, 4))
        story.append(
            table(
                [
                    header_row(["Voce", "Valore"]),
                    [para("Punti di rischio", "cell"), para(breakdown.get("punti_rischio"), "cell")],
                    [para("Sconto di fiducia", "cell"), para(breakdown.get("sconto_fiducia"), "cell")],
                    [para("Punteggio finale", "cell"), para(breakdown.get("punteggio_finale", score), "cell")],
                ],
                [60 * mm, 110 * mm],
            )
        )
    h2("Controlli puliti")
    if clean_checks:
        story.append(para(", ".join(clean_checks) + "."))
        story.append(
            para(
                "Un controllo pulito vale solo per la fonte indicata: non cancella "
                "segnali di rischio da altre fonti e non equivale a una certificazione.",
                "small",
            )
        )
    else:
        story.append(para("Nessun controllo pulito registrato nel report."))

    # ---------------------------------------------------------- 2. timeline
    h1("Timeline (solo date da evidenze)")
    story.append(
        para(
            "Eventi datati già presenti nel report (scansione, dominio, certificati, "
            "registri, avvisi): nessuna data è stata inventata o dedotta da testi liberi.",
            "small",
        )
    )
    story.append(Spacer(1, 3))
    if timeline:
        rows = [header_row(["Data", "Evento", "Fonte", "Confidenza data"])]
        for event in timeline[:_MAX_TIMELINE]:
            rows.append(
                [
                    para(event["data"], "cell"),
                    para(event["evento"], "cell", limit=600),
                    para(event["fonte"], "cell"),
                    para(event["confidenza"], "cell"),
                ]
            )
        story.append(table(rows, [42 * mm, 72 * mm, 34 * mm, 22 * mm]))
        if len(timeline) > _MAX_TIMELINE:
            story.append(
                para(
                    f"Timeline troncata nel PDF a {_MAX_TIMELINE} eventi su "
                    f"{len(timeline)}: elenco completo nel report JSON.",
                    "small",
                )
            )
    else:
        story.append(para("Nessun evento datato nelle evidenze raccolte nel report."))

    # ----------------------------------------------------------- 3. finding
    h1("Finding")
    if findings:
        rows = [header_row(["Codice", "Severità", "Confidenza", "Dettaglio", "Fonte"])]
        for finding in findings[:_MAX_FINDINGS]:
            rows.append(
                [
                    para(finding["codice"], "cell"),
                    para(finding["severita"], "cell"),
                    para(finding["confidenza"], "cell"),
                    para(finding["dettaglio"] or "—", "cell", limit=1200),
                    para(finding["fonte"], "cell"),
                ]
            )
        story.append(table(rows, [36 * mm, 18 * mm, 20 * mm, 66 * mm, 30 * mm]))
        if len(findings) > _MAX_FINDINGS:
            story.append(
                para(
                    f"Finding troncati nel PDF a {_MAX_FINDINGS} su {len(findings)}: "
                    "elenco completo nel report JSON.",
                    "small",
                )
            )
    else:
        story.append(
            para(
                "Nessun finding registrato nel report. L'assenza di finding non "
                "prova che il target sia pulito: dipende dalla copertura delle fonti."
            )
        )

    # ------------------------------------------------- 4. superficie/contatti
    h1("Superficie e contatti osservati")

    def list_value(values: Any) -> str:
        items = [str(v) for v in _values(values) if _text(v)]
        if not items:
            return "nessuno osservato nel report"
        shown = ", ".join(items[:_MAX_LIST_ITEMS])
        if len(items) > _MAX_LIST_ITEMS:
            shown += f" … (+{len(items) - _MAX_LIST_ITEMS} altri nel report JSON)"
        return shown

    surface_rows = [
        header_row(["Elemento", "Valore osservato"]),
        [para("Sottodomini", "cell"), para(list_value(state.get("subdomains")), "cell", limit=2000)],
        [para("Email sul sito", "cell"), para(list_value(state.get("emails")), "cell", limit=2000)],
        [para("Telefoni sul sito", "cell"), para(list_value(state.get("phones")), "cell", limit=2000)],
        [para("IP risolto", "cell"), para(state.get("resolved_ip") or "n/d", "cell")],
        [para("Nameserver", "cell"), para(list_value(state.get("nameservers")), "cell")],
        [para("Registrar WHOIS", "cell"), para(state.get("whois_registrar") or "n/d", "cell")],
        [para("Scadenza dominio", "cell"), para(state.get("whois_expires") or "n/d", "cell")],
        [para("Certificato: emittente", "cell"), para(state.get("cert_issuer") or "n/d", "cell")],
        [para("Certificato: scadenza", "cell"), para(state.get("cert_not_after") or "n/d", "cell")],
        [
            para("Avvisi regolatori", "cell"),
            para(list_value(state.get("regulator_warnings")), "cell", limit=2000),
        ],
    ]
    story.append(table(surface_rows, [45 * mm, 125 * mm]))
    story.append(
        para(
            "Valori estratti dallo stato confrontabile della scansione "
            "(snapshot watch): sono osservazioni alla data del report, non dati live.",
            "small",
        )
    )

    # ---------------------------------------------- 5. fonti/errori/copertura
    h1("Fonti, errori e copertura")
    statuses = _mapping(report.get("source_status"))
    errors = _values(report.get("errors"))
    if coverage:
        pct = coverage.get("pct_ok")
        pct_text = f"{round(float(pct) * 100)}%" if isinstance(pct, (int, float)) else "n/d"
        coverage_rows = [
            header_row(["Voce di copertura", "Valore"]),
            [para("Fonti totali", "cell"), para(coverage.get("total"), "cell")],
            [para("Fonti ok", "cell"), para(f"{coverage.get('ok', 'n/d')} ({pct_text})", "cell")],
            [para("Fonti in errore", "cell"), para(coverage.get("error"), "cell")],
            [para("Fonti saltate", "cell"), para(coverage.get("skipped"), "cell")],
            [para("Modalità scansione", "cell"), para(coverage.get("scan_mode") or "n/d", "cell")],
            [
                para("Fonti decisive mancanti", "cell"),
                para(list_value(coverage.get("decisive_missing")), "cell"),
            ],
            [
                para("Copertura insufficiente", "cell"),
                para("sì" if coverage.get("coverage_insufficient") else "no", "cell"),
            ],
        ]
        story.append(table(coverage_rows, [60 * mm, 110 * mm]))
        story.append(Spacer(1, 4))
    else:
        story.append(
            para(
                "Copertura non dichiarata nel verdetto del report: la tabella delle "
                "fonti qui sotto è l'unico riferimento disponibile."
            )
        )
        story.append(Spacer(1, 3))
    h2("Stato delle fonti")
    if statuses:
        rows = [header_row(["Fonte", "Stato", "Motivo / dettaglio"])]
        for source in sorted(statuses, key=lambda s: str(s).lower()):
            detail = statuses[source]
            if isinstance(detail, Mapping):
                status = _text(detail.get("status") or detail.get("stato"), "n/d")
                reason = _text(
                    detail.get("reason")
                    or detail.get("motivo")
                    or detail.get("message")
                    or detail.get("detail")
                )
            else:
                status, reason = _text(detail, "n/d"), ""
            rows.append(
                [para(source, "cell"), para(status, "cell"), para(reason or "—", "cell", limit=600)]
            )
        story.append(table(rows, [55 * mm, 28 * mm, 87 * mm]))
    else:
        story.append(para("Stato delle fonti non registrato nel report (source_status assente)."))
    h2("Errori")
    if errors:
        rows = [header_row(["Fonte", "Errore"])]
        for error in errors:
            if isinstance(error, Mapping):
                rows.append(
                    [
                        para(error.get("source") or error.get("fonte") or "n/d", "cell"),
                        para(
                            error.get("message") or error.get("errore") or error,
                            "cell",
                            limit=800,
                        ),
                    ]
                )
            else:
                rows.append([para("n/d", "cell"), para(error, "cell", limit=800)])
        story.append(table(rows, [55 * mm, 115 * mm]))
        story.append(
            para(
                "Un errore di fonte non è un esito negativo: riduce la copertura e "
                "può impedire un verdetto PULITO.",
                "small",
            )
        )
    else:
        story.append(para("Nessun errore di fonte registrato nel report."))

    # ------------------------------------------------------ 6. evidenze/hash
    h1("Evidenze e hash")
    story.append(
        para(
            "Gli hash provano l'integrità dei file dal momento della raccolta: "
            "non provano da soli l'autenticità della fonte né l'identità "
            "dell'operatore. Conservare gli originali separatamente da questo PDF."
        )
    )
    story.append(Spacer(1, 3))
    if bundle:
        bundle_rows = [
            header_row(["Elemento del bundle", "Valore"]),
            [para("Cartella bundle", "cell"), para(bundle.get("bundle_dir") or "n/d", "cell", limit=600)],
            [para("Manifest", "cell"), para(bundle.get("manifest") or "n/d", "cell", limit=600)],
            [
                para("SHA-256 del manifest", "cell"),
                para(bundle.get("manifest_sha256") or "n/d", "mono"),
            ],
            [para("Creato (UTC)", "cell"), para(bundle.get("created_utc") or "n/d", "cell")],
            [para("Screenshot", "cell"), para(bundle.get("screenshot") or "n/d", "cell", limit=600)],
        ]
        story.append(table(bundle_rows, [45 * mm, 125 * mm]))
        story.append(Spacer(1, 4))
        files = [f for f in _values(bundle.get("files")) if isinstance(f, Mapping)]
        if files:
            rows = [header_row(["File", "Tipo", "Byte", "SHA-256"])]
            for entry in files:
                rows.append(
                    [
                        para(entry.get("file") or entry.get("name") or "?", "cell", limit=300),
                        para(entry.get("kind") or entry.get("tipo") or "n/d", "cell"),
                        para(entry.get("bytes"), "cell"),
                        para(entry.get("sha256") or "n/d", "mono"),
                    ]
                )
            story.append(table(rows, [42 * mm, 28 * mm, 16 * mm, 84 * mm]))
        else:
            story.append(para("Elenco file del bundle non presente nel report."))
        for note in _values(bundle.get("notes")):
            if _text(note):
                story.append(
                    Paragraph(
                        escape(_sanitize(note, limit=800)),
                        styles["bullet"],
                        bulletText="•",
                    )
                )
    else:
        story.append(
            para(
                "Nessun bundle prove collegato nel report (evidence_bundle assente): "
                "restano gli hash dichiarati nelle sezioni del report, qui sotto."
            )
        )
    story.append(Spacer(1, 4))
    h2("Hash dichiarati nel report e impronta del sorgente")
    hash_rows = [header_row(["Elemento", "SHA-256"])]
    hash_rows.append(
        [
            para("Report sorgente (JSON canonico, chiavi ordinate)", "cell"),
            para(_report_sha256(report), "mono"),
        ]
    )
    for label, value in hashes:
        hash_rows.append([para(label, "cell", limit=300), para(value, "mono")])
    story.append(table(hash_rows, [70 * mm, 100 * mm]))
    if not hashes:
        story.append(
            para(
                "Nessun altro hash SHA-256 dichiarato nelle sezioni del report.",
                "small",
            )
        )

    # --------------------------------------------------------- 7. limiti/metodo
    h1("Limiti e metodo")
    h2("Metodo")
    story.append(
        para(
            "Questo PDF è stato generato offline dal solo dict del report di "
            f"scansione del {scanned_at}: verdetto, breakdown, finding, timeline, "
            "stato delle fonti ed evidenze sono riportati così come registrati, "
            "senza nuova raccolta, senza accesso alla rete e senza riaprire i "
            "file del bundle prove. L'impronta SHA-256 del report sorgente "
            "(sezione Evidenze e hash) consente di verificare a quale JSON "
            "esatto questo documento si riferisce."
        )
    )
    h2("Limiti")
    limits = [
        "Analisi tecnica preliminare: non è un parere legale né una perizia giudiziaria.",
        "Il punteggio è euristico: segnali indipendenti convergono, ma un singolo "
        "indizio non prova frode e l'assenza di segnali non prova legittimità.",
        "Errori o fonti saltate riducono la copertura: un esito mancante non è "
        "un esito negativo (vedi sezione Fonti, errori e copertura).",
        "Nessuna attribuzione certa dell'identità dell'operatore o del "
        "beneficiario economico finale è contenuta in questo rapporto.",
        "I dati sono una fotografia alla data della scansione: dominio, "
        "contenuti, certificati e contatti possono essere cambiati dopo.",
        "Testi molto lunghi possono essere troncati nel PDF con dicitura "
        "esplicita; il valore completo resta nel report JSON sorgente.",
        "Per uso formale o giudiziario acquisire documenti ufficiali aggiornati "
        "(registri, visure, certificati) e conservare originali e hash separatamente.",
    ]
    if verdict.get("insufficient_data") or coverage.get("coverage_insufficient"):
        limits.insert(
            2,
            "Copertura dichiarata insufficiente nel report: il verdetto va letto "
            "come DA VERIFICARE finché le fonti decisive mancanti non sono acquisite.",
        )
    if any(key in report for key in ("ai_insights", "gemini_analysis")):
        limits.append(
            "Il report contiene una sintesi AI: non è stata usata come prova in "
            "questo PDF e non sostituisce le evidenze elencate."
        )
    for limit in limits:
        story.append(Paragraph(escape(limit), styles["bullet"], bulletText="•"))
    story.append(Spacer(1, 6))
    story.append(
        box(
            "Conclusione",
            f"Esito registrato nel report: {verdict_label} (punteggio {_fmt(score)}). "
            "La decisione finale su azioni, segnalazioni o versamenti spetta "
            "all'analista e, dove serve, a un legale o alle autorità competenti, "
            "sulla base delle evidenze e dei limiti dichiarati sopra.",
            bg="#eef2ff",
            border="#2563eb",
        )
    )

    # ------------------------------------------------------------- rendering
    footer_left = _sanitize(
        "osintr — rapporto forense singolo target"
        + (f" · caso {case_ref}" if case_ref else "")
        + f" · scansione {scanned_at}"
    )[:110]
    header_right = _sanitize(f"{target} — RISERVATO")[:90]

    class _NumberedCanvas(pdf_canvas.Canvas):
        """Footer/header con totale pagine: disegnati al salvataggio."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._saved_page_states: list[dict[str, Any]] = []

        def showPage(self) -> None:  # noqa: N802 - API reportlab
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total = len(self._saved_page_states)
            for state_dict in self._saved_page_states:
                self.__dict__.update(state_dict)
                self._draw_decorations(total)
                super().showPage()
            super().save()

        def _draw_decorations(self, total: int) -> None:
            page_width, page_height = A4
            self.saveState()
            self.setStrokeColor(line)
            self.setLineWidth(0.4)
            self.line(20 * mm, 15 * mm, page_width - 20 * mm, 15 * mm)
            self.setFont("Helvetica", 7.5)
            self.setFillColor(grey)
            self.drawString(20 * mm, 11.5 * mm, footer_left)
            self.drawRightString(
                page_width - 20 * mm,
                11.5 * mm,
                f"Pagina {self._pageNumber} di {total}",
            )
            if self._pageNumber > 1:
                self.drawRightString(
                    page_width - 20 * mm, page_height - 13 * mm, header_right
                )
                self.line(
                    20 * mm,
                    page_height - 15 * mm,
                    page_width - 20 * mm,
                    page_height - 15 * mm,
                )
            self.restoreState()

    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(destination.parent), prefix=destination.name + ".", suffix=".tmp"
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        doc = SimpleDocTemplate(
            str(tmp_path),
            pagesize=A4,
            leftMargin=20 * mm,
            rightMargin=20 * mm,
            topMargin=20 * mm,
            bottomMargin=20 * mm,
            title=_sanitize(f"Rapporto forense — {target}"),
            author=_sanitize(analyst or "osintr"),
            subject=_sanitize(
                f"Verdetto {verdict_label} ({_fmt(score)})"
                + (f", caso {case_ref}" if case_ref else "")
            ),
            keywords="osintr,forense,osint",
        )
        doc.build(story, canvasmaker=_NumberedCanvas)
        os.replace(tmp_path, destination)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return destination
