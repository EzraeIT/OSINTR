"""Confronto offline tra scansioni dello stesso caso (v0.16.0).

``compare_case_scans`` accetta, senza rete e senza modificare nulla:

- una lista di report di scansione (dict, come salvati in JSON);
- una lista di eventi caso (dict come quelli di
  ``CaseStore.show_case(...)["events"]``: ``kind``/``target``/``path``/
  ``created_at``/``data``), caricando il report JSON collegato da ``path``;
- un dict caso con chiave ``events`` (o ``eventi``), un singolo report,
  oppure una lista di percorsi a file JSON di report.

Le scansioni vengono raggruppate per target, ordinate per data e
confrontate prima/ultima e a coppie consecutive usando esclusivamente
``snapshot_state``/``diff_states`` di :mod:`osintr.analysis.watch`: qui non
si reinventa nessun confronto. L'output e' un dict in italiano, pronto
per essere serializzato in JSON o reso a terminale con
:func:`render_case_compare`.

Onesta' forense: i file collegati mancanti o non validi sono dichiarati
(``file_mancanti``/``file_non_validi``) ed esclusi dai confronti — un
report mancante non deve far sembrare "scomparsi" finding, sottodomini o
contatti. Gli eventi che non sono scansioni (watch, forensics, pivot)
sono dichiarati in ``eventi_ignorati``.
"""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .watch import diff_states, snapshot_state

__all__ = ["compare_case_scans", "render_case_compare"]

# kind di evento caso che rappresentano una scansione confrontabile.
_SCAN_KINDS = {"", "scansione", "scan", "scansione-target", "target-scan"}
_SEVERITY_ORDER = {"alta": 0, "media": 1, "bassa": 2}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _text(value: Any) -> str:
    return str(value).strip() if value not in (None, "") else ""


def _strings(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return sorted({str(v) for v in value if v not in (None, "")})
    return []


def _parse_date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    try:
        from ..domain.timeparse import parse_iso_datetime

        parsed = parse_iso_datetime(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_report(item: Mapping[str, Any]) -> bool:
    """Un dict e' un report se porta target/verdetto/sezioni di scansione."""
    if item.get("mode") == "pivot":
        return False
    return any(
        key in item
        for key in (
            "verdict",
            "scanned_at",
            "target_normalized",
            "findings",
            "site_findings",
            "source_status",
            "http_fingerprint",
            "domain_surface",
        )
    )


def _is_event(item: Mapping[str, Any]) -> bool:
    return any(key in item for key in ("kind", "created_at", "summary")) and (
        "path" in item or "data" in item
    )


def _normalise_items(
    case_events_or_reports: Any,
) -> list[Any]:
    """Riduce gli ingressi accettati a una lista piatta di elementi."""
    if case_events_or_reports is None:
        return []
    if isinstance(case_events_or_reports, Mapping):
        for key in ("events", "eventi", "reports", "report", "scansioni", "scans"):
            value = case_events_or_reports.get(key)
            if isinstance(value, (list, tuple)):
                return list(value)
        return [case_events_or_reports]
    if isinstance(case_events_or_reports, (str, Path)):
        return [case_events_or_reports]
    if isinstance(case_events_or_reports, Sequence):
        return list(case_events_or_reports)
    return [case_events_or_reports]


def _load_report_file(
    path_text: str,
    *,
    target_hint: str,
    missing: list[dict[str, Any]],
    invalid: list[dict[str, Any]],
) -> Mapping[str, Any] | None:
    path = Path(path_text)
    if not path.is_file():
        missing.append(
            {
                "percorso": path_text,
                "target": target_hint or None,
                "motivo": "file del report non trovato: scansione esclusa dal confronto",
            }
        )
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        invalid.append(
            {
                "percorso": path_text,
                "target": target_hint or None,
                "motivo": f"file del report non leggibile come JSON ({type(exc).__name__}): "
                "scansione esclusa dal confronto",
            }
        )
        return None
    if not isinstance(data, Mapping):
        invalid.append(
            {
                "percorso": path_text,
                "target": target_hint or None,
                "motivo": "il file non contiene un oggetto JSON (report atteso): "
                "scansione esclusa dal confronto",
            }
        )
        return None
    if data.get("mode") == "pivot":
        invalid.append(
            {
                "percorso": path_text,
                "target": target_hint or None,
                "motivo": "report pivot (rete di target), non una singola scansione: "
                "escluso dal confronto per target",
            }
        )
        return None
    return data


def _scan_record(
    report: Mapping[str, Any],
    *,
    order: int,
    path_text: str = "",
    event_target: str = "",
    event_created_at: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Riepilogo di una scansione + snapshot confrontabile."""
    state = snapshot_state(report)
    target = (
        _text(report.get("target_normalized"))
        or _text(report.get("target"))
        or _text(state.get("target"))
        or event_target
        or "target non dichiarato"
    )
    # Lo snapshot deve raggruppare/confrontare sullo stesso target dichiarato.
    state = {**state, "target": target}
    scanned_at = _text(report.get("scanned_at")) or _text(state.get("scanned_at"))
    if scanned_at:
        state = {**state, "scanned_at": scanned_at}
    _raw_state_score = state.get("score")
    if not (isinstance(_raw_state_score, (int, float))
            and not isinstance(_raw_state_score, bool)
            and math.isfinite(float(_raw_state_score))):
        state = {**state, "score": None}
    verdict = _mapping(report.get("verdict"))
    raw_score = verdict.get("score", state.get("score"))
    score = (
        raw_score
        if isinstance(raw_score, (int, float))
        and not isinstance(raw_score, bool)
        and math.isfinite(float(raw_score))
        else None
    )
    performance = _mapping(report.get("performance"))
    coverage = _mapping(report.get("coverage"))
    outcomes = _mapping(coverage.get("source_outcomes"))
    mode = (
        _text(report.get("scan_mode"))
        or _text(performance.get("mode"))
        or ("fast" if performance.get("fast") else "")
        or None
    )
    record: dict[str, Any] = {
        "target": target,
        "tipo": _text(report.get("type")) or None,
        "data_scansione": scanned_at or None,
        "registrata_il": event_created_at or None,
        "percorso": path_text or None,
        "verdetto": verdict.get("verdict", state.get("verdict")),
        "punteggio": score,
        "finding": _strings(state.get("finding_codes")),
        "sottodomini": _strings(state.get("subdomains")),
        "contatti": {
            "email": _strings(state.get("emails")),
            "telefoni": _strings(state.get("phones")),
        },
        "societa": _mapping(state.get("company_snapshot")).get("companies") or [],
        "soggetti_societari": (
            _mapping(state.get("company_snapshot")).get("people") or []
        ),
        "soggetti_societari_riepilogo": (
            _mapping(state.get("company_snapshot")).get("summary") or {}
        ),
        "copertura": {
            "modalita": mode,
            "fonti_errore": sum(
                1 for v in outcomes.values() if str(v).startswith("error")
            ) if outcomes else None,
            "fonti_ok": sum(1 for v in outcomes.values() if v == "ok") if outcomes else None,
        },
        "stato": state,
        "_ordine": order,
        "_data_ordinamento": _parse_date(scanned_at)
        or _parse_date(event_created_at),
    }
    if note:
        record["nota"] = note
    return record


def _collect_scans(
    items: list[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    scans: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []

    for order, item in enumerate(items):
        # Percorso diretto a un file JSON di report.
        if isinstance(item, (str, Path)):
            report = _load_report_file(
                str(item), target_hint="", missing=missing, invalid=invalid
            )
            if report is not None:
                scans.append(_scan_record(report, order=order, path_text=str(item)))
            continue
        if not isinstance(item, Mapping):
            ignored.append(
                {
                    "motivo": f"elemento non riconosciuto ({type(item).__name__}): ignorato",
                    "target": None,
                    "tipo_evento": None,
                }
            )
            continue

        # Wrapper {"report": {...}, "path": ...} usato da alcuni export.
        wrapped = item.get("report")
        if isinstance(wrapped, Mapping) and _is_report(wrapped):
            scans.append(
                _scan_record(
                    wrapped,
                    order=order,
                    path_text=_text(item.get("path")),
                    event_target=_text(item.get("target")),
                    event_created_at=_text(item.get("created_at")),
                )
            )
            continue

        if _is_event(item) and not _is_report(item):
            kind = _text(item.get("kind")).lower()
            event_target = _text(item.get("target"))
            path_text = _text(item.get("path"))
            created_at = _text(item.get("created_at"))
            data = _mapping(item.get("data"))
            if kind not in _SCAN_KINDS:
                ignored.append(
                    {
                        "motivo": f"evento '{kind or '?'}' non e' una scansione: "
                        "escluso dal confronto",
                        "target": event_target or None,
                        "tipo_evento": kind or None,
                        "percorso": path_text or None,
                    }
                )
                continue
            if path_text:
                report = _load_report_file(
                    path_text,
                    target_hint=event_target,
                    missing=missing,
                    invalid=invalid,
                )
                if report is not None:
                    scans.append(
                        _scan_record(
                            report,
                            order=order,
                            path_text=path_text,
                            event_target=event_target,
                            event_created_at=created_at,
                        )
                    )
                continue
            # Nessun file collegato: se l'evento ha registrato verdetto e
            # punteggio si confronta solo quello, dichiarandolo. Finding,
            # sottodomini e contatti restano vuoti perche' non registrati:
            # la nota lo dice, il diff va letto con questo limite.
            if data.get("verdict") is not None or data.get("score") is not None:
                synthetic = {
                    "target": event_target,
                    "scanned_at": data.get("scanned_at") or created_at,
                    "verdict": {
                        "verdict": data.get("verdict"),
                        "score": data.get("score"),
                    },
                }
                scans.append(
                    _scan_record(
                        synthetic,
                        order=order,
                        event_target=event_target,
                        event_created_at=created_at,
                        note=(
                            "report completo non collegato all'evento: confronto "
                            "limitato a verdetto/punteggio registrati; finding, "
                            "sottodomini e contatti non disponibili per questa scansione"
                        ),
                    )
                )
            else:
                ignored.append(
                    {
                        "motivo": "evento scansione senza file collegato e senza "
                        "verdetto/punteggio registrati: nulla da confrontare",
                        "target": event_target or None,
                        "tipo_evento": kind or None,
                        "percorso": None,
                    }
                )
            continue

        if item.get("mode") == "pivot":
            ignored.append(
                {
                    "motivo": "report pivot (rete di target), non una singola "
                    "scansione: escluso dal confronto per target",
                    "target": _text(item.get("target")) or None,
                    "tipo_evento": "pivot",
                }
            )
            continue
        if _is_report(item) or item.get("target") or item.get("target_normalized"):
            scans.append(
                _scan_record(
                    item,
                    order=order,
                    path_text=_text(item.get("_path") or item.get("report_path")),
                )
            )
            continue
        ignored.append(
            {
                "motivo": "dict senza target, verdetto ne' riferimento a un file: ignorato",
                "target": None,
                "tipo_evento": None,
            }
        )
    return scans, missing, invalid, ignored


def _set_delta(old: Sequence[str], new: Sequence[str]) -> dict[str, list[str]]:
    old_set, new_set = set(old), set(new)
    return {
        "nuovi": sorted(new_set - old_set),
        "scomparsi": sorted(old_set - new_set),
    }


def _score_delta(old: Any, new: Any) -> int | float | None:
    if isinstance(old, (int, float)) and not isinstance(old, bool) and isinstance(
        new, (int, float)
    ) and not isinstance(new, bool):
        delta = new - old
        return int(delta) if float(delta).is_integer() else delta
    return None


def _compare_pair(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    diff = diff_states(_mapping(old.get("stato")), _mapping(new.get("stato")))
    changes = [
        {
            "severita": change.get("severity"),
            "tipo": change.get("kind"),
            "dettaglio": change.get("detail"),
        }
        for change in diff.get("changes") or []
        if isinstance(change, Mapping)
    ]
    severities = [str(c["severita"]) for c in changes if c.get("severita")]
    max_severity = (
        min(severities, key=lambda s: _SEVERITY_ORDER.get(s, 3)) if severities else None
    )
    old_contacts = _mapping(old.get("contatti"))
    new_contacts = _mapping(new.get("contatti"))
    warnings: list[str] = []
    old_cov, new_cov = _mapping(old.get("copertura")), _mapping(new.get("copertura"))
    if old_cov.get("modalita") and new_cov.get("modalita") and old_cov["modalita"] != new_cov["modalita"]:
        warnings.append(
            f"modalita' di scansione diverse ({old_cov['modalita']} -> {new_cov['modalita']}): "
            "verdetto e assenze non sono direttamente confrontabili"
        )
    gone = (
        _set_delta(_strings(old.get("finding")), _strings(new.get("finding")))["scomparsi"]
        or _set_delta(_strings(old.get("sottodomini")), _strings(new.get("sottodomini")))["scomparsi"]
    )
    if gone and (new_cov.get("fonti_errore") or 0) > (old_cov.get("fonti_errore") or 0):
        warnings.append(
            "elementi scomparsi con piu' fonti in errore nella scansione recente: "
            "potrebbe essere copertura ridotta, non rimozione reale"
        )
    old_company = _mapping(_mapping(old.get("stato")).get("company_snapshot"))
    new_company = _mapping(_mapping(new.get("stato")).get("company_snapshot"))
    company_people_delta = _set_delta(
        _strings(old_company.get("people_signatures")),
        _strings(new_company.get("people_signatures")),
    )
    if company_people_delta["scomparsi"]:
        warnings.append(
            "soggetti societari non piu' presenti nella scheda confrontata: "
            "cessazione non provata senza verifica registro/copertura"
        )
    return {
        "avvertenze": warnings,
        "da": {
            "data_scansione": old.get("data_scansione"),
            "percorso": old.get("percorso"),
            "verdetto": old.get("verdetto"),
            "punteggio": old.get("punteggio"),
        },
        "a": {
            "data_scansione": new.get("data_scansione"),
            "percorso": new.get("percorso"),
            "verdetto": new.get("verdetto"),
            "punteggio": new.get("punteggio"),
        },
        "cambiato": bool(diff.get("changed")),
        "severita_massima": max_severity,
        "verdetto": {
            "prima": old.get("verdetto"),
            "dopo": new.get("verdetto"),
            "cambiato": old.get("verdetto") != new.get("verdetto"),
        },
        "punteggio": {
            "prima": old.get("punteggio"),
            "dopo": new.get("punteggio"),
            "delta": _score_delta(old.get("punteggio"), new.get("punteggio")),
        },
        "finding": _set_delta(_strings(old.get("finding")), _strings(new.get("finding"))),
        "sottodomini": _set_delta(
            _strings(old.get("sottodomini")), _strings(new.get("sottodomini"))
        ),
        "contatti": {
            "email": _set_delta(
                _strings(old_contacts.get("email")), _strings(new_contacts.get("email"))
            ),
            "telefoni": _set_delta(
                _strings(old_contacts.get("telefoni")),
                _strings(new_contacts.get("telefoni")),
            ),
        },
        "soggetti_societari": company_people_delta,
        "cambiamenti": changes,
        "diff": diff,
    }


def compare_case_scans(case_events_or_reports: Any) -> dict[str, Any]:
    """Confronta le scansioni di un caso, raggruppate per target.

    Restituisce un dict in italiano con, per ogni target: elenco ordinato
    delle scansioni (verdetto, punteggio, finding, sottodomini, contatti),
    confronto prima/ultima e confronti tra coppie consecutive. File
    mancanti/non validi ed eventi non-scansione sono dichiarati in
    ``file_mancanti``, ``file_non_validi`` ed ``eventi_ignorati``.
    """
    items = _normalise_items(case_events_or_reports)
    scans, missing, invalid, ignored = _collect_scans(items)

    # Stessa scansione registrata due volte (stesso file o stesso stato e
    # data) non deve fingere un confronto nel tempo.
    seen: set[str] = set()
    unique_scans: list[dict[str, Any]] = []
    duplicates = 0
    for scan in scans:
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "target": str(scan["target"]).casefold(),
                    "path": scan.get("percorso") or "",
                    "date": scan.get("data_scansione") or "",
                    "state": scan.get("stato"),
                },
                sort_keys=True, default=str,
            ).encode()
        ).hexdigest()
        if fingerprint in seen:
            duplicates += 1
            continue
        seen.add(fingerprint)
        unique_scans.append(scan)
    scans = unique_scans

    grouped: dict[str, list[dict[str, Any]]] = {}
    display: dict[str, str] = {}
    for scan in scans:
        key = str(scan["target"]).casefold()
        display.setdefault(key, str(scan["target"]))
        grouped.setdefault(key, []).append(scan)

    targets: list[dict[str, Any]] = []
    for key in sorted(grouped):
        target = display[key]
        records = sorted(
            grouped[key],
            key=lambda r: (
                r["_data_ordinamento"] is None,
                r["_data_ordinamento"] or datetime.min.replace(tzinfo=timezone.utc),
                r["_ordine"],
            ),
        )
        public_records = [
            {k: v for k, v in record.items() if not k.startswith("_")}
            for record in records
        ]
        notes: list[str] = []
        if len(records) < 2:
            notes.append(
                "una sola scansione utilizzabile: confronto prima/ultima non possibile"
            )
        if any(record["data_scansione"] is None for record in records):
            notes.append(
                "data di scansione assente per almeno una scansione: "
                "ordinamento basato su registrazione/ordine di ingresso"
            )
        scores = [r["punteggio"] for r in records]
        dated = [r["_data_ordinamento"] for r in records if r["_data_ordinamento"]]
        trend = {
            "punteggi": scores,
            "delta_totale": (
                _score_delta(scores[0], scores[-1]) if len(scores) >= 2 else None
            ),
            "cambi_verdetto": sum(
                1 for a, b in zip(records, records[1:])
                if a.get("verdetto") != b.get("verdetto")
            ),
            "giorni_prima_ultima": (
                round((max(dated) - min(dated)).total_seconds() / 86400, 2)
                if len(dated) >= 2 else None
            ),
        }
        consecutive = [
            _compare_pair(records[i], records[i + 1]) for i in range(len(records) - 1)
        ]
        targets.append(
            {
                "target": target,
                "totale_scansioni": len(records),
                "scansioni": public_records,
                "prima_ultima": (
                    _compare_pair(records[0], records[-1]) if len(records) >= 2 else None
                ),
                "coppie_consecutive": consecutive,
                "andamento": trend,
                "note": notes,
            }
        )

    changed_targets = [
        entry["target"]
        for entry in targets
        if entry["prima_ultima"] and entry["prima_ultima"]["cambiato"]
    ]
    if not targets:
        summary = (
            "Nessuna scansione utilizzabile da confrontare"
            + (
                f" ({len(missing)} file mancanti, {len(invalid)} file non validi, "
                f"{len(ignored)} eventi ignorati)."
                if (missing or invalid or ignored)
                else "."
            )
        )
    else:
        summary = (
            f"{len(scans)} scansioni utilizzabili su {len(targets)} target; "
            f"cambiamenti prima/ultima su {len(changed_targets)} target"
            + (f" ({', '.join(changed_targets)})" if changed_targets else "")
            + (f"; {duplicates} scansioni duplicate rimosse" if duplicates else "")
            + f"; {len(missing)} file mancanti, {len(invalid)} file non validi, "
            f"{len(ignored)} eventi ignorati."
        )
    return {
        "generato_il": datetime.now(timezone.utc).isoformat(),
        "riepilogo": summary,
        "totale_scansioni": len(scans),
        "totale_target": len(targets),
        "target": targets,
        "duplicati_rimossi": duplicates,
        "file_mancanti": missing,
        "file_non_validi": invalid,
        "eventi_ignorati": ignored,
    }


def _fmt(value: Any) -> str:
    return "n/d" if value in (None, "") else str(value)


def _render_pair(label: str, pair: Mapping[str, Any]) -> list[str]:
    lines = [
        f"  {label}: {_fmt(_mapping(pair.get('da')).get('data_scansione'))} -> "
        f"{_fmt(_mapping(pair.get('a')).get('data_scansione'))}"
    ]
    for warning in pair.get("avvertenze") or []:
        lines.append(f"    avvertenza: {warning}")
    if not pair.get("cambiato"):
        lines.append("    nessun cambiamento rilevato.")
        return lines
    verdict = _mapping(pair.get("verdetto"))
    score = _mapping(pair.get("punteggio"))
    delta = score.get("delta")
    lines.append(
        f"    verdetto {_fmt(verdict.get('prima'))} -> {_fmt(verdict.get('dopo'))}; "
        f"punteggio {_fmt(score.get('prima'))} -> {_fmt(score.get('dopo'))}"
        + (f" (delta {delta:+})" if isinstance(delta, (int, float)) else "")
        + f"; severita' massima {_fmt(pair.get('severita_massima'))}"
    )
    for key, label_it in (
        ("finding", "finding"),
        ("sottodomini", "sottodomini"),
    ):
        delta_set = _mapping(pair.get(key))
        for name in delta_set.get("nuovi") or []:
            lines.append(f"    nuovo in {label_it}: {name}")
        for name in delta_set.get("scomparsi") or []:
            lines.append(f"    scomparso da {label_it}: {name}")
    contacts = _mapping(pair.get("contatti"))
    for key, label_it in (("email", "email"), ("telefoni", "telefoni")):
        delta_set = _mapping(contacts.get(key))
        for name in delta_set.get("nuovi") or []:
            lines.append(f"    nuovo contatto ({label_it}): {name}")
        for name in delta_set.get("scomparsi") or []:
            lines.append(f"    contatto scomparso ({label_it}): {name}")
    company_people = _mapping(pair.get("soggetti_societari"))
    for name in company_people.get("nuovi") or []:
        lines.append(f"    nuovo soggetto societario: {name}")
    for name in company_people.get("scomparsi") or []:
        lines.append(
            f"    soggetto societario non piu' presente: {name} "
            "(cessazione non provata)"
        )
    for change in pair.get("cambiamenti") or []:
        if isinstance(change, Mapping):
            lines.append(
                f"    [{_fmt(change.get('severita'))}] {_fmt(change.get('dettaglio'))}"
            )
    return lines


def render_case_compare(comparison: Mapping[str, Any]) -> str:
    """Rende a terminale (italiano) l'output di :func:`compare_case_scans`."""
    lines = ["CONFRONTO SCANSIONI DEL CASO", str(comparison.get("riepilogo") or "")]
    for entry in comparison.get("target") or []:
        if not isinstance(entry, Mapping):
            continue
        lines.append("")
        lines.append(
            f"TARGET {entry.get('target')} ({entry.get('totale_scansioni')} scansioni)"
        )
        for scan in entry.get("scansioni") or []:
            if isinstance(scan, Mapping):
                lines.append(
                    f"  - {_fmt(scan.get('data_scansione'))}: "
                    f"{_fmt(scan.get('verdetto'))} ({_fmt(scan.get('punteggio'))})"
                    + (f" [{scan['percorso']}]" if scan.get("percorso") else "")
                )
                if scan.get("nota"):
                    lines.append(f"    nota: {scan['nota']}")
        first_last = entry.get("prima_ultima")
        if isinstance(first_last, Mapping):
            lines.extend(_render_pair("Prima/ultima", first_last))
        for index, pair in enumerate(entry.get("coppie_consecutive") or [], start=1):
            if isinstance(pair, Mapping):
                lines.extend(_render_pair(f"Coppia consecutiva {index}", pair))
        trend = _mapping(entry.get("andamento"))
        if trend.get("giorni_prima_ultima") is not None:
            lines.append(
                f"  andamento: {trend['giorni_prima_ultima']} giorni, "
                f"delta punteggio {_fmt(trend.get('delta_totale'))}, "
                f"cambi verdetto {trend.get('cambi_verdetto')}"
            )
        for note in entry.get("note") or []:
            lines.append(f"  nota: {note}")
    for key, label in (
        ("file_mancanti", "FILE MANCANTI (dichiarati, esclusi dal confronto)"),
        ("file_non_validi", "FILE NON VALIDI (dichiarati, esclusi dal confronto)"),
        ("eventi_ignorati", "EVENTI IGNORATI"),
    ):
        entries = comparison.get(key) or []
        if entries:
            lines.append("")
            lines.append(label)
            for entry in entries:
                if isinstance(entry, Mapping):
                    lines.append(
                        f"  - {_fmt(entry.get('percorso'))}: {_fmt(entry.get('motivo'))}"
                    )
    return "\n".join(lines)
