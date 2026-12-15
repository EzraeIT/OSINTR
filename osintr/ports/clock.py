"""Clock port used to make timestamps deterministic in tests."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Protocol


class Clock(Protocol):
    """Source of wall-clock timestamps."""

    def now(self) -> datetime:
        """Return the current time, preferably timezone-aware."""


class SystemClock:
    """Production clock using UTC."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)
