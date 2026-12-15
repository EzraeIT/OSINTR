"""Common source-provider protocol used by composition code."""

from __future__ import annotations

from typing import Any, Protocol


class SourceProvider(Protocol):
    """A provider exposes a stable identifier and a structured fetch method."""

    source_id: str

    def fetch(self, *args: Any, **kwargs: Any) -> Any:
        """Return a source result without hiding provider errors."""
        ...
