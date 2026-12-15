"""Watch schedulabile in locale (v0.17, parte B): piano, non daemon.

Genera un piano di monitoraggio ripetuto per uno o piu' target usando
il watch gia' esistente (``osintr TARGET --watch-check [--watch-alerts]
[--case-ref REF]``) e produce, senza installare ne' avviare nulla:

- righe cron pronte da incollare in ``crontab -e`` (Linux/PC);
- plist launchd pronti da salvare in ``~/Library/LaunchAgents``
  (macOS) con le istruzioni ``launchctl``;
- istruzioni iSH/iSH-AOK oneste: su iOS non c'e' un daemon/cron
  affidabile in background, quindi il comando si lancia a mano (o da
  un PC con cron); nessun trucco viene promesso;
- il riepilogo dei cambiamenti dagli avvisi watch locali esistenti
  (:mod:`osintr.analysis.watch_alerts`) e/o dai diff
  (:func:`osintr.analysis.watch.diff_states`).

Nessun invio automatico, nessun daemon, nessuna installazione
automatica: questo modulo scrive solo stringhe/dict; e' l'utente che
decide se incollare una riga cron o caricare un plist. Gli avvisi
restano locali in ``~/.osintr/watch_alerts.jsonl``.
"""

from __future__ import annotations

import hashlib
import plistlib
import re
import shlex
from pathlib import Path
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence

__all__ = [
    "WATCH_SCHEDULE_LIMITS",
    "build_watch_plan",
    "next_runs",
    "render_launchd_plist",
    "render_watch_plan",
    "render_watch_summary",
    "summarize_watch_changes",
    "watch_change_summary",
]

WATCH_SCHEDULE_LIMITS: tuple[str, ...] = (
    "Nessun daemon e nessuna installazione automatica: il piano genera "
    "comandi/righe cron/plist, l'attivazione e' manuale dell'utente.",
    "Nessun invio automatico: gli avvisi restano locali in "
    "~/.osintr/watch_alerts.jsonl finche' l'utente non li legge.",
    "Su iPhone/iSH-AOK non esiste cron in background affidabile: "
    "l'app deve restare aperta o il controllo va lanciato a mano / da PC.",
    "Ogni esecuzione schedulata e' una scansione completa del target: "
    "costa tempo e rete come una scansione manuale; intervalli troppo "
    "fitti possono sovrapporsi (per questo i target sono sfalsati).",
    "Un cambiamento watch segnala una differenza osservata tra "
    "scansioni, non un illecito: va verificato nel report.",
)

_INTERVAL_ALIASES = {
    "hourly": "hourly",
    "orario": "hourly",
    "ogni-ora": "hourly",
    "daily": "daily",
    "giornaliero": "daily",
    "ogni-giorno": "daily",
    "weekly": "weekly",
    "settimanale": "weekly",
    "ogni-settimana": "weekly",
}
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
_COMMAND_RE = re.compile(r"^[A-Za-z0-9_./~+-]+$")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _check_no_control(value: str, what: str) -> str:
    text = str(value).strip()
    if not text:
        raise ValueError(f"{what} vuoto: indicare un valore")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ValueError(
            f"{what} contiene caratteri di controllo/newline: rifiutato "
            "(protezione da iniezione in cron/plist)"
        )
    return text


def _normalise_interval(
    interval: str | int, weekday: int
) -> dict[str, Any]:
    if isinstance(interval, bool):
        raise ValueError("intervallo watch non valido")
    if isinstance(interval, int) or (
        isinstance(interval, str) and interval.strip().isdigit()
    ):
        hours = int(interval)
        if not 1 <= hours <= 168:
            raise ValueError(
                "intervallo in ore fuori range: usare 1-168 ore, oppure "
                "'hourly'/'daily'/'weekly'"
            )
        if hours == 1:
            return {"kind": "hourly", "hours": 1, "descrizione": "ogni ora"}
        if hours == 24:
            return {"kind": "daily", "hours": 24, "descrizione": "ogni giorno"}
        if hours == 168:
            return {
                "kind": "weekly",
                "hours": 168,
                "weekday": weekday,
                "descrizione": "ogni settimana",
            }
        return {
            "kind": "every_hours",
            "hours": hours,
            "descrizione": f"ogni {hours} ore",
        }
    kind = _INTERVAL_ALIASES.get(str(interval).strip().lower())
    if kind is None:
        raise ValueError(
            "intervallo watch non riconosciuto: usare 'hourly', 'daily', "
            "'weekly' oppure un numero di ore (1-168)"
        )
    result: dict[str, Any] = {
        "kind": kind,
        "hours": {"hourly": 1, "daily": 24, "weekly": 168}[kind],
        "descrizione": {
            "hourly": "ogni ora",
            "daily": "ogni giorno",
            "weekly": "ogni settimana",
        }[kind],
    }
    if kind == "weekly":
        result["weekday"] = weekday
    return result


def _parse_time(value: str) -> tuple[int, int]:
    match = _TIME_RE.match(str(value).strip())
    if not match:
        raise ValueError(
            f"orario watch non valido {value!r}: usare HH:MM (00:00-23:59)"
        )
    return int(match.group(1)), int(match.group(2))


def _shell_path(path: str) -> str:
    """Percorso quotato per shell/cron con ``~`` espandibile.

    ``'~/.osintr/watch.log'`` tra virgolette NON si espande: si usa
    ``$HOME`` fuori dalle virgolette e il resto quotato.
    """

    if path == "~":
        return "$HOME"
    if path.startswith("~/"):
        return "$HOME/" + shlex.quote(path[2:])
    return shlex.quote(path)


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "target"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    return f"{slug}-{digest}"


def _cron_expression(spec: Mapping[str, Any], hour: int, minute: int) -> str:
    kind = spec["kind"]
    if kind == "hourly":
        return f"{minute} * * * *"
    if kind == "daily":
        return f"{minute} {hour} * * *"
    if kind == "weekly":
        return f"{minute} {hour} * * {spec.get('weekday', 1)}"
    return f"{minute} */{spec['hours']} * * *"


def _launchd_schedule(
    spec: Mapping[str, Any], hour: int, minute: int
) -> dict[str, Any]:
    kind = spec["kind"]
    if kind == "hourly":
        return {"StartCalendarInterval": {"Minute": minute}}
    if kind == "daily":
        return {"StartCalendarInterval": {"Hour": hour, "Minute": minute}}
    if kind == "weekly":
        # launchd: Weekday 0=domenica .. 6=sabato (come cron 0-6).
        return {
            "StartCalendarInterval": {
                "Weekday": int(spec.get("weekday", 1)),
                "Hour": hour,
                "Minute": minute,
            }
        }
    return {"StartInterval": int(spec["hours"]) * 3600}


def build_watch_plan(
    targets: Sequence[str] | str,
    *,
    case_ref: str = "",
    interval: str | int = "daily",
    time: str = "08:41",
    weekday: int = 1,
    command: str = "osintr",
    extra_args: Sequence[str] = (),
    alerts: bool = True,
    stagger_minutes: int = 5,
    log_path: str = "~/.osintr/watch.log",
) -> dict[str, Any]:
    """Piano watch schedulabile per i target, senza attivare nulla.

    ``interval``: ``"hourly"``/``"daily"``/``"weekly"`` oppure ore
    (1-168). ``time`` e' l'ora locale HH:MM della prima esecuzione;
    i target successivi sono sfalsati di ``stagger_minutes`` per non
    lanciare scansioni complete in parallelo. Ogni voce contiene
    argv, comando shell quotato, riga cron, plist launchd (dict) e
    istruzioni iSH. Restituisce solo dati: nessuna scrittura su disco,
    nessun daemon, nessun invio.
    """

    if isinstance(targets, str):
        targets = [targets]
    clean_targets: list[str] = []
    for target in targets or []:
        text = _check_no_control(str(target), "target watch")
        if text not in clean_targets:
            clean_targets.append(text)
    if not clean_targets:
        raise ValueError("nessun target watch: indicare almeno un target")
    if not 0 <= int(weekday) <= 6:
        raise ValueError("weekday fuori range: usare 0 (domenica) - 6 (sabato)")
    if not 0 <= int(stagger_minutes) <= 720:
        raise ValueError("stagger_minutes fuori range: usare 0-720")
    command_text = _check_no_control(command, "comando watch")
    if not _COMMAND_RE.match(command_text):
        raise ValueError(
            "comando watch non valido: usare un nome/percorso eseguibile "
            "senza spazi o metacaratteri shell (es. 'osintr')"
        )
    case_text = _check_no_control(case_ref, "case-ref") if case_ref else ""
    extra = [_check_no_control(str(arg), "argomento extra") for arg in extra_args]
    log_text = _check_no_control(log_path, "log watch") if log_path else ""
    hour, minute = _parse_time(time)
    spec = _normalise_interval(interval, int(weekday))

    entries: list[dict[str, Any]] = []
    for index, target in enumerate(clean_targets):
        offset = index * int(stagger_minutes)
        entry_hour = (hour + (minute + offset) // 60) % 24
        entry_minute = (minute + offset) % 60
        argv = [command_text, target, "--watch-check"]
        if alerts:
            argv.append("--watch-alerts")
        if case_text:
            argv += ["--case-ref", case_text]
        argv += extra
        shell_command = " ".join(shlex.quote(part) for part in argv)
        cron_line = f"{_cron_expression(spec, entry_hour, entry_minute)} {shell_command}"
        if log_text:
            cron_line += f" >> {_shell_path(log_text)} 2>&1"
        label = f"com.osintr.watch.{_slug(target)}"
        plist: dict[str, Any] = {
            "Label": label,
            "ProgramArguments": list(argv),
            "RunAtLoad": False,
        }
        plist.update(_launchd_schedule(spec, entry_hour, entry_minute))
        if log_text:
            # launchd non espande ~ ne' $HOME: percorso assoluto della
            # macchina che genera il piano (da verificare se il plist
            # viene spostato su un altro Mac/utente).
            plist["StandardOutPath"] = str(Path(log_text).expanduser())
            plist["StandardErrorPath"] = plist["StandardOutPath"]
        entries.append(
            {
                "target": target,
                "case_ref": case_text,
                "argv": argv,
                "command": shell_command,
                "time": f"{entry_hour:02d}:{entry_minute:02d}",
                "cron": cron_line,
                "launchd_label": label,
                "launchd_plist": plist,
                "launchd_file": f"~/Library/LaunchAgents/{label}.plist",
                "ish_command": shell_command,
            }
        )

    notes = [
        "Piano generato soltanto: nessuna riga cron/plist e' stata "
        "installata e nessun daemon e' stato avviato.",
        "Gli avvisi restano locali (nessun invio automatico): leggerli "
        "con il riepilogo watch o dal file ~/.osintr/watch_alerts.jsonl.",
    ]
    if spec["kind"] == "every_hours" and 24 % int(spec["hours"]):
        notes.append(
            "Cron con intervallo in ore non divisore di 24 riparte a "
            "mezzanotte: l'ultimo intervallo del giorno puo' essere piu' "
            "corto (launchd StartInterval invece e' regolare)."
        )
    if log_text.startswith("~/"):
        notes.append(
            "Nel plist launchd il percorso di log e' assoluto (home di "
            "questa macchina): se il plist viene usato su un altro "
            "Mac/utente, correggere StandardOutPath/StandardErrorPath."
        )
    return {
        "targets": clean_targets,
        "case_ref": case_text,
        "interval": spec,
        "time": f"{hour:02d}:{minute:02d}",
        "weekday": int(weekday),
        "stagger_minutes": int(stagger_minutes),
        "alerts": bool(alerts),
        "entries": entries,
        "cron_lines": [entry["cron"] for entry in entries],
        "ish": {
            "schedulabile_in_background": False,
            "istruzioni": [
                "Su iPhone/iSH-AOK non c'e' cron in background affidabile: "
                "iOS sospende l'app e nessun daemon resta attivo.",
                "Opzione A (consigliata): schedulare da PC/Mac con cron o "
                "launchd usando le righe di questo piano.",
                "Opzione B: lanciare a mano in iSH-AOK il comando di ogni "
                "target quando si vuole il controllo; il comando termina "
                "da solo e stampa i cambiamenti rispetto allo snapshot "
                "precedente.",
                "La prima esecuzione crea lo snapshot iniziale: i "
                "cambiamenti compaiono dal controllo successivo.",
            ],
            "commands": [entry["ish_command"] for entry in entries],
        },
        "invio_automatico": False,
        "daemon": False,
        "installazione_automatica": False,
        "notes": notes,
        "limits": list(WATCH_SCHEDULE_LIMITS),
    }


def render_launchd_plist(entry_or_plan: Mapping[str, Any]) -> str:
    """XML plist launchd da una voce del piano (o dalla prima voce)."""

    entry = entry_or_plan
    if "launchd_plist" not in entry:
        entries = _values(entry.get("entries"))
        if not entries:
            raise ValueError("piano watch senza voci: nessun plist da generare")
        entry = entries[0]
    plist = entry.get("launchd_plist")
    if not isinstance(plist, Mapping):
        raise ValueError("voce watch senza launchd_plist")
    return plistlib.dumps(dict(plist), fmt=plistlib.FMT_XML).decode("utf-8")


def render_watch_plan(plan: Mapping[str, Any], *, platform: str = "all") -> str:
    """Testo italiano del piano per CLI: cron / launchd / iSH."""

    platform_key = str(platform).strip().lower()
    if platform_key not in {"all", "cron", "launchd", "ish", "macos", "linux"}:
        raise ValueError(
            "platform non riconosciuta: usare all/cron/launchd/ish"
        )
    spec = plan.get("interval") if isinstance(plan.get("interval"), Mapping) else {}
    lines = [
        "PIANO WATCH LOCALE (generato soltanto: niente installato, "
        "nessun daemon, nessun invio automatico)",
        f"  target: {', '.join(plan.get('targets') or [])}",
        f"  frequenza: {spec.get('descrizione', 'n/d')} dalle "
        f"{plan.get('time', 'n/d')} (ora locale)"
        + (f", caso {plan['case_ref']}" if plan.get("case_ref") else ""),
    ]
    entries = [e for e in _values(plan.get("entries")) if isinstance(e, Mapping)]
    if platform_key in {"all", "cron", "linux"}:
        lines += [
            "",
            "Cron (Linux/PC): incollare in `crontab -e` le righe seguenti.",
            "Verifica: `crontab -l`. Rimozione: cancellare le righe da "
            "`crontab -e`.",
        ]
        lines += [f"  {entry.get('cron')}" for entry in entries]
    if platform_key in {"all", "launchd", "macos"}:
        lines += [
            "",
            "launchd (macOS): salvare ogni plist nel file indicato, poi "
            "caricarlo a mano:",
            "  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/<file>.plist",
            "Rimozione: launchctl bootout gui/$(id -u)/<label> e "
            "cancellare il plist.",
        ]
        for entry in entries:
            lines.append(f"  # {entry.get('launchd_file')}")
            lines.append(render_launchd_plist(entry).rstrip())
    if platform_key in {"all", "ish"}:
        ish = plan.get("ish") if isinstance(plan.get("ish"), Mapping) else {}
        lines += ["", "iSH / iSH-AOK (iPhone):"]
        lines += [f"  - {item}" for item in _values(ish.get("istruzioni"))]
        lines += [f"  $ {cmd}" for cmd in _values(ish.get("commands"))]
    lines += ["", "Note e limiti:"]
    lines += [f"  - {note}" for note in _values(plan.get("notes"))]
    lines += [f"  - {limit}" for limit in _values(plan.get("limits"))]
    return "\n".join(lines)


def next_runs(
    plan: Mapping[str, Any],
    *,
    from_dt: datetime | None = None,
    count: int = 3,
) -> list[str]:
    """Prossime esecuzioni previste (ISO) della prima voce del piano.

    Calcolo locale deterministico a partire da ``from_dt`` (default:
    adesso, ora locale). Per ``every_hours`` l'ancora e' l'ora del
    piano di oggi; e' una previsione del piano, non una garanzia che
    cron/launchd siano stati installati.
    """

    entries = _values(plan.get("entries"))
    if not entries:
        return []
    spec = plan.get("interval") if isinstance(plan.get("interval"), Mapping) else {}
    hour, minute = _parse_time(str(entries[0].get("time") or plan.get("time") or "08:41"))
    start = from_dt or datetime.now().astimezone()
    runs: list[datetime] = []
    kind = spec.get("kind")
    if kind == "hourly":
        candidate = start.replace(minute=minute, second=0, microsecond=0)
        if candidate <= start:
            candidate += timedelta(hours=1)
        step = timedelta(hours=1)
    elif kind == "every_hours":
        hours = int(spec.get("hours") or 1)
        candidate = start.replace(
            hour=hour, minute=minute, second=0, microsecond=0
        )
        while candidate <= start:
            candidate += timedelta(hours=hours)
        while candidate - timedelta(hours=hours) > start:
            candidate -= timedelta(hours=hours)
        step = timedelta(hours=hours)
    elif kind == "weekly":
        weekday = int(spec.get("weekday", plan.get("weekday", 1)))
        # Python: lunedi=0..domenica=6; cron/launchd: domenica=0.
        python_weekday = (weekday + 6) % 7
        candidate = start.replace(
            hour=hour, minute=minute, second=0, microsecond=0
        )
        candidate += timedelta(days=(python_weekday - start.weekday()) % 7)
        if candidate <= start:
            candidate += timedelta(days=7)
        step = timedelta(days=7)
    else:  # daily
        candidate = start.replace(
            hour=hour, minute=minute, second=0, microsecond=0
        )
        if candidate <= start:
            candidate += timedelta(days=1)
        step = timedelta(days=1)
    for _ in range(max(0, int(count))):
        runs.append(candidate)
        candidate += step
    return [run.isoformat() for run in runs]


def _normalise_severity(value: Any) -> str:
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), "media")


def summarize_watch_changes(
    alerts: Sequence[Mapping[str, Any]] | None = None,
    diffs: Sequence[Mapping[str, Any]] | None = None,
    *,
    alerts_path: str | Any | None = None,
    case_ref: str | None = None,
    target: str | None = None,
    since: str | None = None,
    only_unacknowledged: bool = False,
) -> dict[str, Any]:
    """Riepilogo cambiamenti da avvisi locali e/o diff watch esistenti.

    Se ``alerts`` e ``diffs`` sono entrambi assenti, legge il registro
    locale (``alerts_path`` o il default di ``watch_alerts``). I diff
    senza cambiamenti sono contati a parte (``unchanged_diffs``) e non
    diventano avvisi. Nessun invio: solo lettura e conteggi.
    """

    alert_rows: list[dict[str, Any]] = []
    unchanged = 0
    if alerts is None and diffs is None:
        from .watch_alerts import load_watch_alerts

        alerts = load_watch_alerts(alerts_path)
    for alert in alerts or []:
        if isinstance(alert, Mapping):
            alert_rows.append(dict(alert))
    if diffs:
        from .watch_alerts import build_watch_alert

        for diff in diffs:
            if not isinstance(diff, Mapping):
                continue
            built = build_watch_alert(diff, case_ref=case_ref or "")
            if built is None:
                unchanged += 1
            else:
                alert_rows.append(built)

    filtered: list[dict[str, Any]] = []
    for alert in alert_rows:
        alert_case = str(alert.get("case_ref") or alert.get("caso") or "")
        alert_target = str(alert.get("target") or "")
        created = str(alert.get("creato_il") or alert.get("created_at") or "")
        acknowledged = bool(alert.get("acknowledged")) or (
            alert.get("stato") == "confermato"
        )
        if case_ref is not None and alert_case != case_ref:
            continue
        if target is not None and alert_target != target:
            continue
        if since is not None and created and created < str(since):
            continue
        if only_unacknowledged and acknowledged:
            continue
        filtered.append(alert)

    changes: list[dict[str, Any]] = []
    by_severity = {"alta": 0, "media": 0, "bassa": 0}
    by_target: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    unacknowledged = 0
    for alert in filtered:
        acknowledged = bool(alert.get("acknowledged")) or (
            alert.get("stato") == "confermato"
        )
        if not acknowledged:
            unacknowledged += 1
        alert_target = str(alert.get("target") or "target non dichiarato")
        raw_changes = alert.get("cambiamenti") or alert.get("changes") or []
        if not raw_changes and alert.get("riepilogo"):
            raw_changes = [
                {
                    "severita": alert.get("severita") or alert.get("severity"),
                    "tipo": "avviso",
                    "dettaglio": alert.get("riepilogo"),
                }
            ]
        for change in _values(raw_changes):
            if not isinstance(change, Mapping):
                continue
            severity = _normalise_severity(
                change.get("severita") or change.get("severity")
            )
            kind = str(change.get("tipo") or change.get("kind") or "cambiamento")
            by_severity[severity] += 1
            by_target[alert_target] = by_target.get(alert_target, 0) + 1
            by_kind[kind] = by_kind.get(kind, 0) + 1
            changes.append(
                {
                    "target": alert_target,
                    "case_ref": str(
                        alert.get("case_ref") or alert.get("caso") or ""
                    ),
                    "severita": severity,
                    "severity": severity,
                    "tipo": kind,
                    "kind": kind,
                    "dettaglio": str(
                        change.get("dettaglio") or change.get("detail") or kind
                    ),
                    "creato_il": str(
                        alert.get("creato_il") or alert.get("created_at") or ""
                    ),
                    "acknowledged": acknowledged,
                    "alert_id": str(alert.get("id") or ""),
                }
            )
    changes.sort(
        key=lambda change: (
            _SEVERITY_ORDER.get(change["severita"], 1),
            # Piu' recenti prima a parita' di severita' (ISO ordinabile).
            tuple(-ord(char) for char in change["creato_il"][:19]),
            change["target"],
            change["dettaglio"],
        )
    )
    created_values = sorted(
        str(alert.get("creato_il") or alert.get("created_at") or "")
        for alert in filtered
        if alert.get("creato_il") or alert.get("created_at")
    )
    return {
        "alert_count": len(filtered),
        "unacknowledged_count": unacknowledged,
        "change_count": len(changes),
        "unchanged_diffs": unchanged,
        "by_severity": by_severity,
        "by_target": dict(sorted(by_target.items())),
        "by_kind": dict(sorted(by_kind.items())),
        "targets": sorted(by_target),
        "first_alert_at": created_values[0] if created_values else None,
        "last_alert_at": created_values[-1] if created_values else None,
        "changes": changes,
        "invio_automatico": False,
        "daemon": False,
        "limits": list(WATCH_SCHEDULE_LIMITS),
    }


watch_change_summary = summarize_watch_changes


def render_watch_summary(summary: Mapping[str, Any]) -> str:
    """Testo italiano per CLI dal riepilogo cambiamenti watch."""

    by_severity = summary.get("by_severity") or {}
    lines = [
        "RIEPILOGO WATCH LOCALE (nessun invio automatico)",
        f"  avvisi {summary.get('alert_count', 0)} "
        f"(non confermati {summary.get('unacknowledged_count', 0)}), "
        f"cambiamenti {summary.get('change_count', 0)}: "
        f"alta {by_severity.get('alta', 0)}, media "
        f"{by_severity.get('media', 0)}, bassa {by_severity.get('bassa', 0)}",
    ]
    if summary.get("unchanged_diffs"):
        lines.append(
            f"  diff senza cambiamenti: {summary['unchanged_diffs']}"
        )
    changes = _values(summary.get("changes"))
    if not changes:
        lines.append("  nessun cambiamento registrato nel periodo/filtro.")
    for change in changes:
        if not isinstance(change, Mapping):
            continue
        ack = " [confermato]" if change.get("acknowledged") else ""
        lines.append(
            f"  [{change.get('severita')}] {change.get('target')}: "
            f"{change.get('dettaglio')}{ack}"
        )
    lines.append("  Limiti:")
    lines += [f"    - {limit}" for limit in _values(summary.get("limits"))]
    return "\n".join(lines)
