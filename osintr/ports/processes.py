"""Subprocess port and its structured result."""

from __future__ import annotations

from dataclasses import dataclass
from os import PathLike
from typing import Mapping, Protocol, Sequence


@dataclass(frozen=True)
class ProcessResult:
    """Completed process state, including a timeout as data rather than a loss."""

    command: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return not self.timed_out and self.error is None and self.returncode == 0

    @property
    def status(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.error is not None:
            return "error"
        return "ok" if self.returncode == 0 else "failed"


class ProcessRunner(Protocol):
    """Run a command with bounded lifetime and captured streams."""

    def run(
        self,
        command: Sequence[str | PathLike[str]],
        *,
        timeout: float,
        label: str = "",
        cwd: str | PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult: ...
