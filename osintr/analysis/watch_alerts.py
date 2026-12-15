"""Avvisi watch locali (v0.16.0): registro JSONL, nessun invio automatico.

Un diff watch (``diff_states``) con cambiamenti puo' diventare un avviso
locale con :func:`build_watch_alert` e essere salvato in
``~/.osintr/watch_alerts.jsonl`` (override con la variabile d'ambiente
``OSINTR_WATCH_ALERTS`` o ``OSINTR_WATCH_ALERTS_PATH``). Gli avvisi si
leggono con :func:`load_watch_alerts`/:func:`list_watch_alerts` e si
confermano (ack) con :func:`acknowledge_watch_alert`.

Nessun invio automatico: niente rete, niente email/webhook/notifiche di
sistema. L'avviso resta sul disco dell'utente finche' lui non lo legge;
l'eventuale inoltro e' una scelta manuale fuori da questo modulo.

Scritture atomiche: ogni salvataggio/conferma riscrive il file tramite
file temporaneo nella stessa cartella + ``os.replace`` (e fsync), con
permessi 0600 dove il sistema lo consente. Le righe corrotte gia'
presenti nel file vengono preservate in scrittura e saltate in lettura:
mai cancellare in silenzio dati dell'utente.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

__all__ = [
    "acknowledge_all_watch_alerts",
    "acknowledge_watch_alert",
    "ack_watch_alert",
    "append_watch_alert",
    "build_watch_alert",
    "default_watch_alerts_path",
    "list_watch_alerts",
    "load_watch_alerts",
    "save_watch_alert",
]

_ENV_VARS = ("OSINTR_WATCH_ALERTS", "OSINTR_WATCH_ALERTS_PATH")
_SEVERITY_ORDER = {"alta": 0, "media": 1, "bassa": 2}
_SEVERITY_ALIASES = {
    "alta": "alta",
    "high": "alta",
    "critica": "alta",
    "critical": "alta",
    "media": "media",
    "medium": "media",
    "bassa": "bassa",
    "low": "bassa",
    "info": "bassa",
}


def default_watch_alerts_path() -> Path:
    """Percorso del registro avvisi: env override o ``~/.osintr/...``."""
    for name in _ENV_VARS:
        override = os.environ.get(name, "").strip()
        if override:
            return Path(override).expanduser()
    return Path.home() / ".osintr" / "watch_alerts.jsonl"


def _resolve_path(path: str | Path | None) -> Path:
    return Path(path).expanduser() if path else default_watch_alerts_path()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_severity(value: Any) -> str:
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), "media")


def _max_severity(changes: list[dict[str, Any]]) -> str:
    if not changes:
        return "bassa"
    return min(
        (str(change["severita"]) for change in changes),
        key=lambda severity: _SEVERITY_ORDER.get(severity, 1),
    )


def build_watch_alert(
    diff: Mapping[str, Any],
    case_ref: str = "",
    *,
    created_at: str | None = None,
    alert_id: str | None = None,
    include_unchanged: bool = False,
) -> dict[str, Any] | None:
    """Costruisce un avviso locale da un diff watch.

    Restituisce ``None`` se il diff non ha cambiamenti (un avviso
    "nessun cambiamento" sarebbe solo rumore), salvo
    ``include_unchanged=True``. La severita' dell'avviso e' la massima
    tra i cambiamenti (alta > media > bassa).
    """
    if not isinstance(diff, Mapping):
        raise ValueError("diff watch non valido: atteso un dict da diff_states")
    raw_changes = diff.get("changes") or diff.get("cambiamenti") or []
    changes: list[dict[str, Any]] = []
    for item in raw_changes:
        if not isinstance(item, Mapping):
            continue
        severity = _normalise_severity(item.get("severity") or item.get("severita"))
        kind = str(item.get("kind") or item.get("tipo") or "cambiamento")
        detail = str(item.get("detail") or item.get("dettaglio") or kind)
        changes.append(
            {
                "severita": severity,
                "severity": severity,
                "tipo": kind,
                "kind": kind,
                "dettaglio": detail,
                "detail": detail,
            }
        )
    changed = bool(diff.get("changed", diff.get("cambiato", bool(changes))))
    if not changes and not (include_unchanged and not changed):
        return None
    if not changed and changes:
        # Diff incoerente (changed=False ma cambiamenti presenti): i
        # cambiamenti osservati vincono, l'avviso li dichiara.
        changed = True
    target = str(diff.get("target") or "target non dichiarato")
    severity = _max_severity(changes)
    case_ref = str(case_ref or diff.get("case_ref") or diff.get("caso") or "")
    if changes:
        title = (
            f"Watch {target}: {len(changes)} "
            f"{'cambiamento' if len(changes) == 1 else 'cambiamenti'} "
            f"(severita' {severity})"
        )
        summary = "; ".join(
            f"[{change['severita']}] {change['dettaglio']}" for change in changes
        )
    else:
        title = f"Watch {target}: nessun cambiamento"
        summary = "Nessun cambiamento rilevato rispetto alla scansione precedente."
    return {
        "id": alert_id or uuid.uuid4().hex,
        "creato_il": created_at or _now_iso(),
        "caso": case_ref,
        "case_ref": case_ref,
        "target": target,
        "severita": severity,
        "severity": severity,
        "titolo": title,
        "riepilogo": summary,
        "cambiamenti": changes,
        "changes": changes,
        "scansione_precedente": diff.get("previous_scan")
        or diff.get("scansione_precedente"),
        "scansione_corrente": diff.get("current_scan")
        or diff.get("scansione_corrente"),
        "stato": "nuovo",
        "acknowledged": False,
        "confermato_il": None,
        "canale": "locale",
        "invio_automatico": False,
        "diff": dict(diff),
    }


def _normalise_alert(item: Mapping[str, Any]) -> dict[str, Any]:
    alert = dict(item)
    severity = _normalise_severity(alert.get("severita") or alert.get("severity"))
    alert["severita"] = severity
    alert["severity"] = severity
    case_ref = str(alert.get("case_ref") or alert.get("caso") or "")
    alert["caso"] = case_ref
    alert["case_ref"] = case_ref
    acknowledged = bool(alert.get("acknowledged")) or alert.get("stato") == "confermato"
    alert["acknowledged"] = acknowledged
    alert["stato"] = "confermato" if acknowledged else str(alert.get("stato") or "nuovo")
    alert.setdefault("confermato_il", None)
    alert.setdefault("canale", "locale")
    alert["invio_automatico"] = False
    if not alert.get("id"):
        alert["id"] = uuid.uuid4().hex
    return alert


def _read_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    return [line for line in text.splitlines() if line.strip()]


def _parse_line(line: str) -> dict[str, Any] | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    return _normalise_alert(data) if isinstance(data, Mapping) else None


def _atomic_write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line.rstrip("\n") + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_watch_alerts(
    path: str | Path | None = None,
    *,
    case_ref: str | None = None,
    target: str | None = None,
    only_unacknowledged: bool = False,
) -> list[dict[str, Any]]:
    """Legge gli avvisi dal registro JSONL (ordine del file).

    File assente = nessun avviso. Righe vuote, corrotte o non-oggetto
    vengono saltate senza sollevare eccezioni.
    """
    alerts: list[dict[str, Any]] = []
    for line in _read_lines(_resolve_path(path)):
        alert = _parse_line(line)
        if alert is None:
            continue
        if case_ref is not None and alert.get("case_ref") != case_ref:
            continue
        if target is not None and alert.get("target") != target:
            continue
        if only_unacknowledged and alert.get("acknowledged"):
            continue
        alerts.append(alert)
    return alerts


def list_watch_alerts(
    path: str | Path | None = None,
    *,
    case_ref: str | None = None,
    target: str | None = None,
    acknowledged: bool | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Avvisi dal piu' recente, con filtri opzionali caso/target/stato."""
    alerts = load_watch_alerts(path, case_ref=case_ref, target=target)
    if acknowledged is not None:
        alerts = [a for a in alerts if bool(a.get("acknowledged")) is acknowledged]
    alerts = list(reversed(alerts))
    if limit is not None:
        alerts = alerts[: max(0, int(limit))]
    return alerts


def save_watch_alert(
    alert: Mapping[str, Any] | None,
    path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Salva un avviso nel registro JSONL in modo atomico.

    ``None`` (diff senza cambiamenti) non salva nulla e restituisce
    ``None``. Salvare due volte lo stesso ``id`` aggiorna la riga
    esistente invece di duplicarla. Restituisce l'avviso come salvato.
    """
    if alert is None:
        return None
    if not isinstance(alert, Mapping):
        raise ValueError("avviso watch non valido: atteso un dict da build_watch_alert")
    saved = _normalise_alert(alert)
    saved.setdefault("creato_il", _now_iso())
    resolved = _resolve_path(path)
    lines = _read_lines(resolved)
    new_line = json.dumps(saved, ensure_ascii=False, default=str)
    replaced = False
    out_lines: list[str] = []
    for line in lines:
        existing = _parse_line(line)
        if existing is not None and existing.get("id") == saved["id"]:
            if not replaced:
                out_lines.append(new_line)
                replaced = True
            # eventuali duplicati preesistenti dello stesso id: rimossi
            continue
        out_lines.append(line)
    if not replaced:
        out_lines.append(new_line)
    _atomic_write_lines(resolved, out_lines)
    return saved


# Alias esplicito per chi pensa in termini di append al registro.
append_watch_alert = save_watch_alert


def acknowledge_watch_alert(
    alert_id: str,
    path: str | Path | None = None,
    *,
    acknowledged_at: str | None = None,
) -> dict[str, Any] | None:
    """Conferma (ack) un avviso per id; ``None`` se l'id non esiste.

    La riscrittura del registro e' atomica; confermare un avviso gia'
    confermato lo restituisce invariato (ack idempotente).
    """
    resolved = _resolve_path(path)
    lines = _read_lines(resolved)
    updated: dict[str, Any] | None = None
    out_lines: list[str] = []
    for line in lines:
        alert = _parse_line(line)
        if alert is not None and alert.get("id") == alert_id:
            if not alert.get("acknowledged"):
                alert["acknowledged"] = True
                alert["stato"] = "confermato"
                alert["confermato_il"] = acknowledged_at or _now_iso()
                out_lines.append(json.dumps(alert, ensure_ascii=False, default=str))
            else:
                out_lines.append(line)
            updated = alert
            continue
        out_lines.append(line)
    if updated is None:
        return None
    _atomic_write_lines(resolved, out_lines)
    return updated


ack_watch_alert = acknowledge_watch_alert


def acknowledge_all_watch_alerts(
    path: str | Path | None = None,
    *,
    case_ref: str | None = None,
    target: str | None = None,
    acknowledged_at: str | None = None,
) -> int:
    """Conferma tutti gli avvisi (filtrati) non ancora confermati.

    Restituisce quanti avvisi sono stati confermati da questa chiamata.
    """
    resolved = _resolve_path(path)
    lines = _read_lines(resolved)
    stamp = acknowledged_at or _now_iso()
    count = 0
    out_lines: list[str] = []
    for line in lines:
        alert = _parse_line(line)
        if (
            alert is not None
            and not alert.get("acknowledged")
            and (case_ref is None or alert.get("case_ref") == case_ref)
            and (target is None or alert.get("target") == target)
        ):
            alert["acknowledged"] = True
            alert["stato"] = "confermato"
            alert["confermato_il"] = stamp
            out_lines.append(json.dumps(alert, ensure_ascii=False, default=str))
            count += 1
            continue
        out_lines.append(line)
    if count:
        _atomic_write_lines(resolved, out_lines)
    return count
