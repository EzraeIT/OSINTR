"""Automazione: pipeline, pianificazione, workflow condizionali e sicurezza.

Modulo puro: compone callable registrati in sequenze, pianifica attività
consentite come strutture dati e traccia lo stato di esecuzione in memoria.
Non esegue rete né filesystem e non avvia nulla da solo: l'esecuzione è
sempre esplicita e soggetta ai controlli di sicurezza qui definiti.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional

MAX_STEPS = 50
MAX_RETRIES = 5
_CRON_FIELD = re.compile(r"^(\*|\d+|\d+-\d+|\*/\d+|\d+(,\d+)*)$")


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} deve essere una stringa non vuota")
    return value.strip()


def _validate_cron(expr: str) -> str:
    """Valida un'espressione cron a 5 campi (min ora dom mese dow)."""
    expr = _require_str(expr, "cron")
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("espressione cron deve avere 5 campi")
    for part in parts:
        if not _CRON_FIELD.match(part):
            raise ValueError(f"campo cron non valido: {part!r}")
    return expr


@dataclass
class Step:
    """Un passo di pipeline/workflow: nome, callable e fallback opzionale."""

    name: str
    func: Callable[[Any], Any]
    condition: Callable[[Any], bool] | None = None
    fallback: Callable[[Any], Any] | None = None

    def __post_init__(self) -> None:
        self.name = _require_str(self.name, "name")
        if not callable(self.func):
            raise ValueError("func deve essere callable")


class PipelineBuilder:
    """Compone callable registrati in una pipeline sequenziale."""

    def __init__(self) -> None:
        self._steps: list[Step] = []

    def add_step(self, name: str, func: Callable[[Any], Any]) -> "PipelineBuilder":
        if len(self._steps) >= MAX_STEPS:
            raise ValueError(f"pipeline oltre il massimo di {MAX_STEPS} passi")
        self._steps.append(Step(name=name, func=func))
        return self

    def steps(self) -> list[str]:
        return [s.name for s in self._steps]

    def run(self, data: Any) -> dict[str, Any]:
        """Esegue i passi in ordine; un passo che solleva interrompe la pipeline."""
        if not self._steps:
            raise ValueError("pipeline vuota: nessun passo registrato")
        current = data
        executed: list[str] = []
        for step in self._steps:
            try:
                current = step.func(current)
            except Exception as exc:  # noqa: BLE001 - l'errore entra nel report
                return {"ok": False, "data": current, "executed": executed,
                        "failed_step": step.name,
                        "error": f"{type(exc).__name__}: {exc}"}
            executed.append(step.name)
        return {"ok": True, "data": current, "executed": executed,
                "failed_step": None, "error": None}


@dataclass
class ScheduledTask:
    """Un'attività pianificata (solo struttura dati, nessuna esecuzione)."""

    name: str
    cron: str
    action: str
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "cron": self.cron, "action": self.action,
                "enabled": self.enabled}


class AutomationScheduler:
    """Pianifica attività consentite come strutture dati."""

    def __init__(self) -> None:
        self._tasks: dict[str, ScheduledTask] = {}

    def add_task(self, name: str, cron: str, action: str) -> ScheduledTask:
        name = _require_str(name, "name")
        action = _require_str(action, "action")
        if name in self._tasks:
            raise ValueError(f"attività già pianificata: {name!r}")
        task = ScheduledTask(name=name, cron=_validate_cron(cron), action=action)
        self._tasks[name] = task
        return task

    def remove_task(self, name: str) -> None:
        if self._tasks.pop(_require_str(name, "name"), None) is None:
            raise ValueError(f"attività sconosciuta: {name!r}")

    def list_tasks(self, enabled_only: bool = False) -> list[ScheduledTask]:
        return [t for t in self._tasks.values() if not enabled_only or t.enabled]

    def due_tasks(self, now: Optional[float] = None) -> list[ScheduledTask]:
        """Attività abilitate: la scadenza reale si valuta sul cron; qui si
        restituiscono le abilitate, perché il matching cron è del runner."""
        return self.list_tasks(enabled_only=True)


class ConditionalWorkflowEngine:
    """Esegue passi con condizioni e fallback, registrando l'esito di ognuno."""

    def __init__(self) -> None:
        self._steps: list[Step] = []

    def add_step(self, name: str, func: Callable[[Any], Any],
                 condition: Callable[[Any], bool] | None = None,
                 fallback: Callable[[Any], Any] | None = None) -> None:
        if len(self._steps) >= MAX_STEPS:
            raise ValueError(f"workflow oltre il massimo di {MAX_STEPS} passi")
        self._steps.append(Step(name=name, func=func, condition=condition,
                                fallback=fallback))

    def run(self, data: Any) -> dict[str, Any]:
        if not self._steps:
            raise ValueError("workflow vuoto: nessun passo registrato")
        current = data
        trace: list[dict[str, Any]] = []
        for step in self._steps:
            if step.condition is not None and not step.condition(current):
                trace.append({"step": step.name, "status": "skipped"})
                continue
            try:
                current = step.func(current)
                trace.append({"step": step.name, "status": "ok"})
            except Exception as exc:  # noqa: BLE001 - il fallback gestisce l'errore
                if step.fallback is None:
                    trace.append({"step": step.name, "status": "failed",
                                  "error": f"{type(exc).__name__}: {exc}"})
                    return {"ok": False, "data": current, "trace": trace}
                current = step.fallback(current)
                trace.append({"step": step.name, "status": "fallback"})
        return {"ok": True, "data": current, "trace": trace}


@dataclass
class TaskRetryController:
    """Controlla i retry di un'attività: tentativi, ritardi, stato."""

    max_attempts: int = 3
    base_delay_seconds: float = 1.0
    _attempts: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.max_attempts, int) or self.max_attempts < 1 \
                or self.max_attempts > MAX_RETRIES:
            raise ValueError(f"max_attempts deve essere intero tra 1 e {MAX_RETRIES}")
        if float(self.base_delay_seconds) <= 0:
            raise ValueError("base_delay_seconds deve essere > 0")

    def record_attempt(self, task: str) -> int:
        task = _require_str(task, "task")
        self._attempts[task] = self._attempts.get(task, 0) + 1
        return self._attempts[task]

    def attempts(self, task: str) -> int:
        return self._attempts.get(_require_str(task, "task"), 0)

    def can_retry(self, task: str) -> bool:
        return self.attempts(task) < self.max_attempts

    def delay_for(self, task: str) -> float:
        attempt = self.attempts(task)
        if attempt < 1:
            raise ValueError("nessun tentativo registrato per il task")
        return float(self.base_delay_seconds) * (2 ** (attempt - 1))

    def reset(self, task: str) -> None:
        self._attempts.pop(_require_str(task, "task"), None)


@dataclass
class LogEntry:
    timestamp: float
    level: str
    message: str
    run_id: str = ""


class WorkflowLogger:
    """Log in memoria delle esecuzioni di workflow."""

    LEVELS = ("debug", "info", "warning", "error")

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.time
        self._entries: list[LogEntry] = []

    def log(self, level: str, message: str, run_id: str = "") -> LogEntry:
        if level not in self.LEVELS:
            raise ValueError(f"livello non valido: {level!r}")
        entry = LogEntry(timestamp=self._clock(), level=level,
                         message=_require_str(message, "message"),
                         run_id=run_id)
        self._entries.append(entry)
        return entry

    def entries(self, level: str = "", run_id: str = "") -> list[LogEntry]:
        return [e for e in self._entries
                if (not level or e.level == level)
                and (not run_id or e.run_id == run_id)]

    def errors(self) -> list[LogEntry]:
        return self.entries(level="error")


def export_workflow(name: str, steps: Iterable[str],
                    metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Esporta la definizione di un workflow in forma serializzabile."""
    name = _require_str(name, "name")
    step_list = [_require_str(s, "step") for s in steps]
    if not step_list:
        raise ValueError("steps non può essere vuoto")
    return {"name": name, "steps": step_list,
            "metadata": dict(metadata or {}), "version": 1}


def workflow_to_json(definition: Mapping[str, Any]) -> str:
    return json.dumps(validate_workflow(definition), indent=2, sort_keys=True)


def validate_workflow(definition: Mapping[str, Any]) -> dict[str, Any]:
    """Valida una definizione di workflow e la restituisce normalizzata."""
    if not isinstance(definition, Mapping):
        raise ValueError("definition deve essere una mapping")
    name = _require_str(str(definition.get("name") or ""), "name")
    steps = definition.get("steps")
    if not isinstance(steps, (list, tuple)) or not steps:
        raise ValueError("steps deve essere una lista non vuota")
    step_names = [_require_str(s, "step") for s in steps]
    if len(set(step_names)) != len(step_names):
        raise ValueError("steps contiene nomi duplicati")
    if len(step_names) > MAX_STEPS:
        raise ValueError(f"workflow oltre il massimo di {MAX_STEPS} passi")
    conditions = definition.get("conditions", {})
    if not isinstance(conditions, Mapping):
        raise ValueError("conditions deve essere una mapping")
    for key in conditions:
        if key not in step_names:
            raise ValueError(f"condition per passo sconosciuto: {key!r}")
    return {"name": name, "steps": step_names,
            "conditions": dict(conditions),
            "metadata": dict(definition.get("metadata", {}) or {})}


class ExecutionStateManager:
    """Gestisce lo stato di esecuzione (in memoria) per run id."""

    STATES = ("pending", "running", "succeeded", "failed", "cancelled")

    def __init__(self) -> None:
        self._states: dict[str, str] = {}
        self._history: dict[str, list[str]] = {}

    def start(self, run_id: str) -> None:
        run_id = _require_str(run_id, "run_id")
        if run_id in self._states and self._states[run_id] == "running":
            raise ValueError(f"run già in esecuzione: {run_id!r}")
        self._set(run_id, "running")

    def finish(self, run_id: str, success: bool) -> None:
        self._set(_require_str(run_id, "run_id"),
                  "succeeded" if success else "failed")

    def cancel(self, run_id: str) -> None:
        self._set(_require_str(run_id, "run_id"), "cancelled")

    def state(self, run_id: str) -> str:
        state = self._states.get(_require_str(run_id, "run_id"))
        if state is None:
            raise ValueError(f"run sconosciuto: {run_id!r}")
        return state

    def history(self, run_id: str) -> list[str]:
        return list(self._history.get(_require_str(run_id, "run_id"), []))

    def _set(self, run_id: str, state: str) -> None:
        self._states[run_id] = state
        self._history.setdefault(run_id, []).append(state)


@dataclass
class AutomationSafetyControls:
    """Limiti e autorizzazioni per l'automazione.

    Solo le azioni in ``allowed_actions`` possono essere eseguite; i limiti
    su passi, retry e durata impediscono esecuzioni incontrollate.
    """

    allowed_actions: frozenset[str] = frozenset()
    max_steps: int = MAX_STEPS
    max_retries: int = MAX_RETRIES
    max_duration_seconds: float = 3600.0
    require_approval_for: frozenset[str] = frozenset({"send_email", "send_message",
                                                      "purchase", "delete"})

    def __post_init__(self) -> None:
        if not isinstance(self.max_steps, int) or not 1 <= self.max_steps <= MAX_STEPS:
            raise ValueError(f"max_steps deve essere intero tra 1 e {MAX_STEPS}")
        if not isinstance(self.max_retries, int) or not 0 <= self.max_retries <= MAX_RETRIES:
            raise ValueError(f"max_retries deve essere intero tra 0 e {MAX_RETRIES}")
        if float(self.max_duration_seconds) <= 0:
            raise ValueError("max_duration_seconds deve essere > 0")

    def is_allowed(self, action: str) -> bool:
        return _require_str(action, "action") in self.allowed_actions

    def authorize(self, action: str, approved: bool = False) -> dict[str, Any]:
        """Verifica se un'azione può partire: deve essere consentita e, se
        sensibile, approvata esplicitamente."""
        action = _require_str(action, "action")
        if not self.is_allowed(action):
            return {"action": action, "authorized": False,
                    "reason": "azione_non_consentita"}
        if action in self.require_approval_for and not approved:
            return {"action": action, "authorized": False,
                    "reason": "approvazione_richiesta"}
        return {"action": action, "authorized": True, "reason": ""}

    def check_limits(self, steps: int, retries: int,
                     duration_seconds: float) -> list[str]:
        violations: list[str] = []
        if steps > self.max_steps:
            violations.append(f"passi {steps} oltre il massimo {self.max_steps}")
        if retries > self.max_retries:
            violations.append(f"retry {retries} oltre il massimo {self.max_retries}")
        if duration_seconds > self.max_duration_seconds:
            violations.append("durata oltre il massimo consentito")
        return violations


__all__ = [
    "MAX_STEPS", "MAX_RETRIES", "Step", "PipelineBuilder", "ScheduledTask",
    "AutomationScheduler", "ConditionalWorkflowEngine", "TaskRetryController",
    "LogEntry", "WorkflowLogger", "ExecutionStateManager",
    "AutomationSafetyControls",
    "export_workflow", "workflow_to_json", "validate_workflow",
]
