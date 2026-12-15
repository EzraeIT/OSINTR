"""Report rendering port."""

from __future__ import annotations

from os import PathLike
from typing import Any, Mapping, Protocol


class ReportRenderer(Protocol):
    """Render a complete persisted model into a supplied temporary path."""

    def __call__(
        self,
        payload: Mapping[str, Any],
        destination: str | PathLike[str],
        **kwargs: Any,
    ) -> Any: ...
