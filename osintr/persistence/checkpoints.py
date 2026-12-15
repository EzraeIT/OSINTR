"""Atomic file checkpoints for resumable workflows."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping

from ..ports.clock import Clock, SystemClock
from .json_store import JsonStore


class FileCheckpointStore:
    """Persist follow-leads state with the historical filename convention."""

    def __init__(self, root: str | Path, clock: Clock | None = None) -> None:
        self.root = Path(root)
        self.clock = clock or SystemClock()
        self.json = JsonStore()

    def path_for(self, target: str) -> Path:
        safe_name = re.sub(r"[^a-zA-Z0-9._+-]", "_", target)
        return self.root / f"checkpoint_{safe_name}.json"

    def save(
        self,
        target: str,
        visited: set[str],
        max_depth: int,
        max_leads: int,
        do_analyze: bool,
    ) -> Path:
        payload: dict[str, Any] = {
            "root_target": target,
            "visited": sorted(visited),
            "max_depth": max_depth,
            "max_leads": max_leads,
            "do_analyze": do_analyze,
            "saved_at": self.clock.now().isoformat(),
        }
        path = self.path_for(target)
        self.json.write(path, payload)
        return path

    def load(self, target: str) -> Mapping[str, Any] | None:
        path = self.path_for(target)
        if not path.exists():
            return None
        try:
            value = self.json.read(path)
        except (OSError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    def clear(self, target: str) -> None:
        path = self.path_for(target)
        try:
            path.unlink()
        except FileNotFoundError:
            return


__all__ = ["FileCheckpointStore"]
