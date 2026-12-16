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
import math
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    ref TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'aperto'
);
CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'nota',
    text TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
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
CREATE INDEX IF NOT EXISTS idx_case_notes_ref ON case_notes(ref, id);
CREATE INDEX IF NOT EXISTS idx_case_targets_ref ON case_targets(ref, added_at);
CREATE INDEX IF NOT EXISTS idx_case_events_ref ON case_events(ref, id);
CREATE INDEX IF NOT EXISTS idx_watch_target ON watch_snapshots(target, id);
"""


def default_cases_db() -> Path:
    override = os.environ.get("OSINTR_CASES_DB")
    if override:
        return Path(override)
    return Path.home() / ".osintr" / "cases.db"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


CASE_STATUSES = ("aperto", "in-corso", "in-attesa", "chiuso", "archiviato")
NOTE_KINDS = ("nota", "decisione")


def _clean_ref(ref: str) -> str:
    cleaned = str(ref or "").strip()
    if not cleaned:
        raise ValueError("riferimento caso vuoto")
    return cleaned


def _clean_status(status: str) -> str:
    cleaned = str(status or "").strip().lower().replace("_", "-").replace(" ", "-")
    if cleaned not in CASE_STATUSES:
        raise ValueError(
            "stato caso non valido: " + (cleaned or "(vuoto)")
            + " (validi: " + ", ".join(CASE_STATUSES) + ")"
        )
    return cleaned


def _json_safe(value: Any) -> Any:
    """NaN/infiniti -> None: il JSON salvato resta leggibile ovunque."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


class CaseStore:
    """Archivio casi/watch locale. Ogni metodo apre e chiude la connessione."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_cases_db()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.executescript(_SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
            if "status" not in columns:
                try:
                    conn.execute(
                        "ALTER TABLE cases ADD COLUMN status "
                        "TEXT NOT NULL DEFAULT 'aperto'"
                    )
                except sqlite3.OperationalError as exc:
                    if "duplicate column" not in str(exc).lower():
                        raise
            conn.commit()
        except BaseException:
            conn.close()
            raise
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """Transazione con chiusura garantita.

        ``with sqlite3.Connection`` da solo committa/rollbacka ma NON
        chiude: prima ogni metodo lasciava una connessione aperta.
        """
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _ensure_case_conn(conn, ref, title="", notes="", status=None) -> None:
        now = _now()
        conn.execute(
            "INSERT INTO cases(ref,title,notes,created_at,updated_at,status)"
            " VALUES(?,?,?,?,?,?)"
            " ON CONFLICT(ref) DO UPDATE SET"
            " title=CASE WHEN excluded.title<>'' THEN excluded.title"
            " ELSE cases.title END,"
            " notes=CASE WHEN excluded.notes<>'' THEN excluded.notes"
            " ELSE cases.notes END,"
            " status=COALESCE(?, cases.status),"
            " updated_at=excluded.updated_at",
            (ref, title, notes, now, now, status or "aperto", status),
        )

    # -- casi ---------------------------------------------------------
    def ensure_case(
        self, ref: str, title: str = "", notes: str = "", status: str | None = None
    ) -> dict[str, Any]:
        ref = _clean_ref(ref)
        clean_status = _clean_status(status) if status else None
        with self._session() as conn:
            self._ensure_case_conn(conn, ref, title, notes, clean_status)
        return self.show_case(ref) or {}

    def set_status(self, ref: str, status: str) -> dict[str, Any] | None:
        ref = _clean_ref(ref)
        clean_status = _clean_status(status)
        with self._session() as conn:
            cursor = conn.execute(
                "UPDATE cases SET status=?, updated_at=? WHERE ref=?",
                (clean_status, _now(), ref),
            )
            if cursor.rowcount == 0:
                return None
        return self.show_case(ref)

    def add_note(
        self,
        ref: str,
        text: str,
        kind: str = "nota",
        rationale: str = "",
        author: str = "",
        target: str = "",
    ) -> dict[str, Any]:
        """Nota o decisione dell'utente, con data: mai riscrive il passato."""
        ref = _clean_ref(ref)
        clean_kind = str(kind or "nota").strip().lower()
        if clean_kind not in NOTE_KINDS:
            raise ValueError("tipo nota non valido: " + clean_kind)
        clean_text = str(text or "").strip()
        if not clean_text:
            raise ValueError("testo della nota/decisione vuoto")
        now = _now()
        with self._session() as conn:
            self._ensure_case_conn(conn, ref)
            cursor = conn.execute(
                "INSERT INTO case_notes(ref,kind,text,rationale,author,target,created_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (ref, clean_kind, clean_text, str(rationale or "").strip(),
                 str(author or "").strip(), str(target or "").strip(), now),
            )
            note_id = cursor.lastrowid
            conn.execute("UPDATE cases SET updated_at=? WHERE ref=?", (now, ref))
            row = conn.execute(
                "SELECT * FROM case_notes WHERE id=?", (note_id,)
            ).fetchone()
        return dict(row)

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
        ref = _clean_ref(ref)
        now = _now()
        with self._session() as conn:
            self._ensure_case_conn(conn, ref)
            if target:
                conn.execute(
                    "INSERT INTO case_targets(ref,target,target_type,added_at)"
                    " VALUES(?,?,?,?) ON CONFLICT(ref,target) DO UPDATE SET"
                    " target_type=CASE WHEN excluded.target_type<>''"
                    " THEN excluded.target_type ELSE case_targets.target_type END",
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
                    json.dumps(_json_safe(dict(data or {})), ensure_ascii=False, default=str, allow_nan=False),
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

    def list_cases(self, status: str | None = None) -> list[dict[str, Any]]:
        clean_status = _clean_status(status) if status else None
        with self._session() as conn:
            rows = conn.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM case_targets t WHERE t.ref=c.ref) AS targets,"
                " (SELECT COUNT(*) FROM case_events e WHERE e.ref=c.ref) AS events,"
                " (SELECT COUNT(*) FROM case_notes n WHERE n.ref=c.ref AND n.kind='nota') AS note_utente,"
                " (SELECT COUNT(*) FROM case_notes n WHERE n.ref=c.ref AND n.kind='decisione') AS decisioni"
                " FROM cases c WHERE (? IS NULL OR c.status=?) ORDER BY c.updated_at DESC",
                (clean_status, clean_status),
            ).fetchall()
        return [dict(r) for r in rows]

    def show_case(self, ref: str) -> dict[str, Any] | None:
        ref = str(ref or "").strip()
        with self._session() as conn:
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM cases WHERE ref=?", (ref,)).fetchone()
            if row is None:
                return None
            targets = conn.execute(
                "SELECT target,target_type,added_at FROM case_targets WHERE ref=? ORDER BY added_at",
                (ref,),
            ).fetchall()
            notes = conn.execute(
                "SELECT id,kind,text,rationale,author,target,created_at FROM case_notes"
                " WHERE ref=? ORDER BY id",
                (ref,),
            ).fetchall()
            events = conn.execute(
                "SELECT kind,target,summary,path,created_at,data_json FROM case_events"
                " WHERE ref=? ORDER BY id",
                (ref,),
            ).fetchall()
        out = dict(row)
        out.setdefault("status", "aperto")
        out["targets"] = [dict(t) for t in targets]
        out["note_utente"] = [dict(n) for n in notes if n["kind"] == "nota"]
        out["decisioni"] = [dict(n) for n in notes if n["kind"] == "decisione"]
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
        with self._session() as conn:
            conn.execute(
                "INSERT INTO watch_snapshots(target,ref,created_at,report_path,state_json)"
                " VALUES(?,?,?,?,?)",
                (
                    target,
                    ref,
                    _now(),
                    report_path,
                    json.dumps(_json_safe(dict(state)), ensure_ascii=False, default=str, allow_nan=False),
                ),
            )

    def latest_snapshot(self, target: str) -> dict[str, Any] | None:
        with self._session() as conn:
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
        with self._session() as conn:
            rows = conn.execute(
                "SELECT target, ref, MAX(created_at) AS last_at, COUNT(*) AS snapshots"
                " FROM watch_snapshots GROUP BY target, ref ORDER BY last_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def case_to_markdown(case: Mapping[str, Any]) -> str:
    from ..analysis.graph_model import redact_text

    def safe(value: Any) -> str:
        return redact_text(value, limit=100_000)

    lines = [
        f"# Caso {safe(case.get('ref', '?'))}",
        "",
    ]
    if case.get("title"):
        lines.append(f"**Titolo:** {safe(case['title'])}")
    if case.get("notes"):
        lines.append(f"**Note:** {safe(case['notes'])}")
    lines.append(f"**Stato:** {case.get('status') or 'aperto'}")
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
            lines.append(f"- {safe(t.get('target'))} [{safe(t.get('target_type') or '?')}] dal {safe(t.get('added_at'))}")
    else:
        lines.append("- nessuno")
    for key, heading in (("decisioni", "Decisioni"), ("note_utente", "Note dell'utente")):
        entries = case.get(key) or []
        lines += ["", f"## {heading}", ""]
        if entries:
            for entry in entries:
                line = f"- {safe(entry.get('created_at'))} · {safe(entry.get('text'))}"
                if entry.get("rationale"):
                    line += f" — motivo: {safe(entry['rationale'])}"
                if entry.get("target"):
                    line += f" [target: {safe(entry['target'])}]"
                if entry.get("author"):
                    line += f" ({safe(entry['author'])})"
                lines.append(line)
        else:
            lines.append("- nessuna")
    lines += ["", "## Eventi", ""]
    events = case.get("events") or []
    if events:
        for e in events:
            lines.append(
                f"- {safe(e.get('created_at'))} · {safe(e.get('kind'))} · {safe(e.get('summary'))}"
                + (f" · `{safe(e['path'])}`" if e.get("path") else "")
            )
    else:
        lines.append("- nessuno")
    lines.append("")
    return "\n".join(lines)
