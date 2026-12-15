"""Persistence ports; implementations live outside the domain."""

from __future__ import annotations

from os import PathLike
from typing import Any, Mapping, Protocol


PathValue = str | PathLike[str]


class ResultStore(Protocol):
    """Read and publish JSON results or intermediate case documents."""

    def write(self, path: PathValue, value: Any) -> None: ...

    def read(self, path: PathValue) -> Any: ...


class CheckpointStore(Protocol):
    """Durable resume state for a follow-leads workflow."""

    def save(
        self,
        target: str,
        visited: set[str],
        max_depth: int,
        max_leads: int,
        do_analyze: bool,
    ) -> PathValue: ...

    def load(self, target: str) -> Mapping[str, Any] | None: ...

    def clear(self, target: str) -> None: ...
