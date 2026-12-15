"""Archivio casi locale (SQLite stdlib, nessun server, nessun multi-utente).

Ogni scansione/pivot con ``--case-ref`` viene registrata automaticamente:
caso, target collegati, eventi (scansioni, bundle prove, watch) con
riferimento al file JSON prodotto. Il database vive in
``~/.osintr/cases.db`` (permessi 0600); ``OSINTR_CASES_DB`` lo sposta
(utile nei test e su iSH). Nessuna chiave API finisce nel database:
si salvano solo riferimenti, verdetti e percorsi.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    ref TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_targets (
    ref TEXT NOT NULL,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL,
    PRIMARY KEY (ref, target)
);
CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS watch_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    report_path TEXT NOT NULL DEFAULT '',
    state_json TEXT NOT NULL
);
"""


def default_cases_db() -> Path:
    override = os.environ.get("OSINTR_CASES_DB")
    if override:
        return Path(override)
    return Path.home() / ".osintr" / "cases.db"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CaseStore:
    """Archivio casi/watch locale. Ogni metodo apre e chiude la connessione."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_cases_db()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        conn.executescript(_SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return conn

    # -- casi ---------------------------------------------------------
    def ensure_case(self, ref: str, title: str = "", notes: str = "") -> dict[str, Any]:
        ref = ref.strip()
        if not ref:
            raise ValueError("riferimento caso vuoto")
        now = _now()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE ref=?", (ref,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO cases(ref,title,notes,created_at,updated_at) VALUES(?,?,?,?,?)",
                    (ref, title, notes, now, now),
                )
            else:
                conn.execute(
                    "UPDATE cases SET title=CASE WHEN ?<>'' THEN ? ELSE title END,"
                    " notes=CASE WHEN ?<>'' THEN ? ELSE notes END, updated_at=? WHERE ref=?",
                    (title, title, notes, notes, now, ref),
                )
        return self.show_case(ref) or {}

    def record_event(
        self,
        ref: str,
        kind: str,
        target: str = "",
        target_type: str = "",
        summary: str = "",
        path: str = "",
        data: Mapping[str, Any] | None = None,
    ) -> None:
        self.ensure_case(ref)
        now = _now()
        with self._connect() as conn:
            if target:
                conn.execute(
                    "INSERT OR IGNORE INTO case_targets(ref,target,target_type,added_at)"
                    " VALUES(?,?,?,?)",
                    (ref, target, target_type, now),
                )
            conn.execute(
                "INSERT INTO case_events(ref,kind,target,summary,path,created_at,data_json)"
                " VALUES(?,?,?,?,?,?,?)",
                (
                    ref,
                    kind,
                    target,
                    summary,
                    path,
                    now,
                    json.dumps(dict(data or {}), ensure_ascii=False, default=str),
                ),
            )
            conn.execute("UPDATE cases SET updated_at=? WHERE ref=?", (now, ref))

    def record_scan(
        self,
        ref: str,
        target: str,
        target_type: str,
        report: Mapping[str, Any],
        path: str = "",
        kind: str = "scansione",
    ) -> None:
        verdict = report.get("verdict") if isinstance(report.get("verdict"), Mapping) else {}
        summary = (
            f"{target} [{target_type}] verdetto {verdict.get('verdict', '?')}"
            f" punteggio {verdict.get('score', '?')}"
        )
        bundle = report.get("evidence_bundle")
        data: dict[str, Any] = {
            "verdict": verdict.get("verdict"),
            "score": verdict.get("score"),
            "scanned_at": report.get("scanned_at"),
        }
        if isinstance(bundle, Mapping) and bundle.get("manifest"):
            data["evidence_manifest"] = str(bundle["manifest"])
            data["evidence_manifest_sha256"] = bundle.get("manifest_sha256")
        self.record_event(ref, kind, target, target_type, summary, path, data)

    def list_cases(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM case_targets t WHERE t.ref=c.ref) AS targets,"
                " (SELECT COUNT(*) FROM case_events e WHERE e.ref=c.ref) AS events"
                " FROM cases c ORDER BY c.updated_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def show_case(self, ref: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE ref=?", (ref,)).fetchone()
            if row is None:
                return None
            targets = conn.execute(
                "SELECT target,target_type,added_at FROM case_targets WHERE ref=? ORDER BY added_at",
                (ref,),
            ).fetchall()
            events = conn.execute(
                "SELECT kind,target,summary,path,created_at,data_json FROM case_events"
                " WHERE ref=? ORDER BY id",
                (ref,),
            ).fetchall()
        out = dict(row)
        out["targets"] = [dict(t) for t in targets]
        out["events"] = []
        for e in events:
            item = dict(e)
            try:
                item["data"] = json.loads(item.pop("data_json") or "{}")
            except ValueError:
                item["data"] = {}
            out["events"].append(item)
        return out

    # -- watch --------------------------------------------------------
    def save_snapshot(
        self, target: str, state: Mapping[str, Any], ref: str = "", report_path: str = ""
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO watch_snapshots(target,ref,created_at,report_path,state_json)"
                " VALUES(?,?,?,?,?)",
                (
                    target,
                    ref,
                    _now(),
                    report_path,
                    json.dumps(dict(state), ensure_ascii=False, default=str),
                ),
            )

    def latest_snapshot(self, target: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM watch_snapshots WHERE target=? ORDER BY id DESC LIMIT 1",
                (target,),
            ).fetchone()
        if row is None:
            return None
        out = dict(row)
        try:
            out["state"] = json.loads(out.pop("state_json") or "{}")
        except ValueError:
            out["state"] = {}
        return out

    def list_snapshots(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT target, ref, MAX(created_at) AS last_at, COUNT(*) AS snapshots"
                " FROM watch_snapshots GROUP BY target, ref ORDER BY last_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def case_to_markdown(case: Mapping[str, Any]) -> str:
    lines = [
        f"# Caso {case.get('ref', '?')}",
        "",
    ]
    if case.get("title"):
        lines.append(f"**Titolo:** {case['title']}")
    if case.get("notes"):
        lines.append(f"**Note:** {case['notes']}")
    lines += [
        f"**Creato:** {case.get('created_at', '?')}  ",
        f"**Aggiornato:** {case.get('updated_at', '?')}",
        "",
        "## Target collegati",
        "",
    ]
    targets = case.get("targets") or []
    if targets:
        for t in targets:
            lines.append(f"- {t.get('target')} [{t.get('target_type') or '?'}] dal {t.get('added_at')}")
    else:
        lines.append("- nessuno")
    lines += ["", "## Eventi", ""]
    events = case.get("events") or []
    if events:
        for e in events:
            lines.append(
                f"- {e.get('created_at')} · {e.get('kind')} · {e.get('summary')}"
                + (f" · `{e['path']}`" if e.get("path") else "")
            )
    else:
        lines.append("- nessuno")
    lines.append("")
    return "\n".join(lines)
